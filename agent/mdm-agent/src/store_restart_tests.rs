// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Tests of `store_restart.rs` with `appstore.rs` and the applications plugin: a store install
//! that needs a restart waits, goes on after it, and always ends.

use super::*;
use crate::appstore::{load, mark, restarted, settle, starting};
use crate::plugins::applications::StoreApps;
use crate::state::State;
use crate::sys::FakeSys;
use mdm_core::api::SettingReport;
use mdm_core::local::{StoreApp, StoreRestart, StoreState};
use mdm_core::policy::{MergedSetting, Setting, SettingState};
use serde_json::json;
use std::path::PathBuf;

const ME: &str = "session:1";
const PENDING: &str =
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending";

/// Tests that set what runs at the start of the computer take turns.
static ONE: Mutex<()> = Mutex::new(());

struct Pc {
    dir: PathBuf,
    sys: FakeSys,
    applied: BTreeMap<String, Value>,
    reports: Vec<SettingReport>,
    extra: Vec<(&'static str, Value)>,
}

impl Drop for Pc {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Pc {
    fn new() -> Pc {
        let dir = std::env::temp_dir().join(format!("mydm-restart-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let sys = FakeSys::new(Platform::Windows);
        *sys.desktops.lock().unwrap() = vec![1];
        let pc = Pc {
            dir,
            sys,
            applied: BTreeMap::new(),
            reports: vec![],
            extra: vec![],
        };
        pc.answers(0);
        pc.start(100);
        crate::appstore::request(&pc.dir, &pc.policy(), "tool", ME).unwrap();
        pc
    }

    /// The installer's exit code from now on.
    fn answers(&self, code: i32) {
        self.sys.answer(r"C:\cache\tool.exe", code, "");
    }

    /// Another start of the computer.
    fn start(&self, at: u64) {
        *self.sys.boot.lock().unwrap() = Some(at);
    }

    /// What Windows lists: the app, or nothing.
    fn lists(&self, version: Option<&str>) {
        self.sys.answer("powershell.exe", 0, version.unwrap_or(""));
    }

    fn policy(&self) -> MergedPolicy {
        let app = json!({"name": "Tool", "format": "exe", "install_args": ["/S"],
            "display_name": "Tool", "display_name_match": "exact",
            "mdm": {"sha256": "c".repeat(64), "local_path": r"C:\cache\tool.exe"}});
        let one = |t: &str, id: &str, v: Value| MergedSetting {
            setting: serde_json::from_value::<Setting>(json!({"type": t, "id": id, "value": v}))
                .unwrap(),
            policy_id: uuid::Uuid::nil(),
            policy_version: 1,
            priority: 0,
        };
        MergedPolicy {
            settings: std::iter::once(one("desktop.store_app@1", "tool", app))
                .chain(self.extra.iter().map(|(t, v)| one(t, "x", v.clone())))
                .collect(),
            overridden: vec![],
        }
    }

    /// The store's part of a round; whether the app was marked.
    fn round(&mut self) -> bool {
        let mut m = self.policy();
        let marked = mark(&self.dir, &mut m);
        starting(&self.dir, &mut m, &marked, &boot(&self.sys));
        let key = "desktop.store_app#tool".to_string();
        let r = StoreApps.apply(
            &self.sys,
            "tool",
            &m.settings[0].setting.value,
            self.applied.get(&key),
        );
        if let Some(rec) = r.record {
            self.applied.insert(key, rec);
        }
        self.reports = vec![SettingReport {
            setting_type: "desktop.store_app@1".into(),
            id: "tool".into(),
            scope: Default::default(),
            state: r.state,
            detail: r.detail,
        }];
        after_apply(&self.dir, &m, &self.applied, &marked);
        settle(&self.dir, &m, &self.reports, &marked);
        !marked.is_empty()
    }

    fn app(&self) -> StoreApp {
        let mut st = State::default_for_tests();
        st.applied = self.applied.clone();
        st.last_settings = self.reports.clone();
        crate::appstore::list(&st, &self.policy(), &load(&self.dir)).remove(0)
    }

    fn installs(&self) -> usize {
        self.sys
            .ran()
            .iter()
            .filter(|c| c.starts_with(r"C:\cache\tool.exe"))
            .count()
    }
}

#[test]
fn an_install_that_a_restart_finishes_waits_and_ends_after_it() {
    let mut pc = Pc::new();
    pc.answers(3010);
    assert!(pc.round());
    let a = pc.app();
    assert_eq!(a.state, StoreState::Installing, "older clients: still busy");
    assert_eq!(a.restart, Some(StoreRestart::Finish));
    assert_eq!(a.progress, None);
    // Rounds before the restart leave it alone, but keep its package.
    assert!(!pc.round());
    assert_eq!(pc.installs(), 1);
    let mut m = pc.policy();
    mark(&pc.dir, &mut m);
    assert_eq!(m.settings[0].setting.value["mdm"]["keep"], true);
    // The agent alone restarted: nothing goes on yet.
    assert!(restarted(&pc.dir, &boot(&pc.sys)).is_empty());
    assert_eq!(pc.app().restart, Some(StoreRestart::Finish));
    // The computer restarted, and Windows lists the app now.
    pc.start(200);
    pc.lists(Some("found:1.0"));
    assert_eq!(restarted(&pc.dir, &boot(&pc.sys)), ["tool"]);
    assert_eq!(pc.app().restart, None);
    pc.round();
    assert!(load(&pc.dir).is_empty(), "done");
}

#[test]
fn an_installer_that_wants_a_restart_first_runs_again_after_it() {
    for code in [3017, 0x8007_0BC9_u32 as i32] {
        let mut pc = Pc::new();
        pc.answers(code);
        pc.round();
        assert_eq!(pc.reports[0].state, SettingState::Pending);
        assert_eq!(pc.app().restart, Some(StoreRestart::Retry));
        pc.start(200);
        restarted(&pc.dir, &boot(&pc.sys));
        pc.answers(0);
        pc.round();
        assert_eq!(pc.installs(), 2);
        assert!(load(&pc.dir).is_empty());
    }
}

#[test]
fn a_failure_waits_only_while_windows_waits_for_a_restart() {
    let mut pc = Pc::new();
    pc.answers(1603);
    pc.round();
    assert_eq!(pc.app().state, StoreState::Failed);
    assert_eq!(pc.app().restart, None);

    let mut pc = Pc::new();
    pc.answers(1603);
    pc.sys
        .reg_set(PENDING, "x", &crate::sys::RegValue::Dword(1))
        .unwrap();
    pc.round();
    assert_eq!(pc.app().restart, Some(StoreRestart::Retry));
}

#[test]
fn an_installer_that_restarts_the_computer_every_time_is_given_up() {
    let mut pc = Pc::new();
    // Each time the computer goes off while it runs: the round never gets to its end.
    for at in 1..=3 {
        pc.start(at);
        restarted(&pc.dir, &boot(&pc.sys));
        let mut m = pc.policy();
        let marked = mark(&pc.dir, &mut m);
        starting(&pc.dir, &mut m, &marked, &boot(&pc.sys));
        assert_eq!(m.settings[0].setting.value["mdm"]["requested"], true);
    }
    pc.start(4);
    restarted(&pc.dir, &boot(&pc.sys));
    pc.round();
    assert_eq!(pc.installs(), 0, "not run a fourth time");
    let a = pc.app();
    assert_eq!(a.state, StoreState::Failed);
    assert!(a.detail.is_some());
    assert!(!pc.round(), "and it stays so");
    // Until someone asks again.
    assert_eq!(
        crate::appstore::request(&pc.dir, &pc.policy(), "tool", ME),
        Ok(true)
    );
    assert!(pc.round());
}

#[test]
fn automatic_restarts_go_through_the_schedule_with_their_warning() {
    let mut pc = Pc::new();
    pc.answers(3010);
    pc.round();
    let asked = |pc: &Pc| {
        crate::schedule::restart_state(&pc.dir)
            .requested_at
            .is_some()
    };
    assert!(!asked(&pc), "without the setting the person decides");

    let mut pc = Pc::new();
    pc.extra = vec![(
        "desktop.startup_install@1",
        json!({"restart": "automatic", "warning_minutes": 7}),
    )];
    pc.answers(3010);
    pc.sys.answer("shutdown.exe", 0, "");
    pc.round();
    assert!(asked(&pc));
    let gate = crate::schedule::Gate::open();
    let r = crate::schedule::restart_round(&pc.dir, &pc.sys, &gate);
    assert_eq!(r.as_deref(), Some("restart in 7 min"));
    assert!(pc
        .sys
        .ran()
        .iter()
        .any(|c| c.starts_with("shutdown.exe /r /t 420")));
}

#[test]
fn restart_now_only_for_people_here_and_when_something_waits() {
    let mut pc = Pc::new();
    pc.sys.answer("shutdown.exe", 0, "");
    let now =
        |pc: &Pc, who: &str, ok: bool| restart_now(&pc.dir, &pc.sys, who, ok).map_err(|e| e.0);
    assert_eq!(now(&pc, ME, false), Err("gone"));
    pc.answers(3010);
    pc.round();
    assert_eq!(now(&pc, "session:9", false), Err("refused"));
    *pc.sys.desktops.lock().unwrap() = vec![1, 2];
    assert_eq!(now(&pc, ME, false), Err("others"));
    assert_eq!(now(&pc, ME, true), Ok(()));
    *pc.sys.desktops.lock().unwrap() = vec![1];
    assert_eq!(now(&pc, ME, false), Ok(()));
}

#[test]
fn the_view_covers_the_sign_in_once_and_ends_by_itself() {
    let mut pc = Pc::new();
    let apps = ["tool".to_string()];
    let now = Utc::now();
    let ask = |pc: &Pc, boot: &str| {
        let m = pc.policy();
        covers(&pc.dir, &pc.sys, &m, boot, false).map(|r| {
            let mut run = Running::hidden(&r, false);
            for (k, i) in items(&m, &apps) {
                run.add(k, i);
            }
            run.show(now);
            run
        })
    };
    pc.sys.desktops.lock().unwrap().clear();
    assert!(ask(&pc, "b").is_none(), "only where the policy says so");
    pc.extra = vec![(
        "desktop.startup_install@1",
        json!({"before_sign_in": true, "max_minutes": 9999}),
    )];
    let run = ask(&pc, "b").unwrap();
    let v = run.view.clone();
    assert_eq!(v.names, ["Tool"]);
    assert_eq!(v.until, now + Duration::minutes(120), "never longer");
    // Someone works here already.
    pc.sys.desktops.lock().unwrap().push(1);
    assert!(ask(&pc, "b").is_none());
    pc.sys.desktops.lock().unwrap().clear();
    // Shown in this start of the computer: not again when the agent restarts.
    std::fs::write(pc.dir.join(SHOWN), "b").unwrap();
    assert!(ask(&pc, "b").is_none());
    assert!(ask(&pc, "c").is_some());
    pc.extra.push(("windows.kiosk@1", json!({})));
    assert!(ask(&pc, "c").is_none(), "a kiosk has nobody to wait for");

    // Which app, and how many are done.
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let key = "desktop.store_app#tool";
    set_running(Some(run));
    assert_eq!(running(now), Some(v.clone()));
    starts("desktop.password#x");
    assert_eq!(running(now).unwrap().current, None, "not one of the apps");
    starts(key);
    assert_eq!(running(now).unwrap().current.as_deref(), Some("Tool"));
    ended(key, SettingState::Pending, None);
    assert_eq!(running(now).unwrap().done, 0);
    ended(key, SettingState::Applied, None);
    let r = running(now).unwrap();
    assert_eq!((r.done, r.current), (1, None));
    assert_eq!(running(v.until), None);
    set_running(None);
}

#[test]
fn restarts_again_while_the_system_asks_but_not_for_ever() {
    let pc = Pc::new();
    assert_eq!(
        next(&pc.dir, true),
        Next::Done,
        "only for apps from the store"
    );
    save_chain(&pc.dir, &Chain::default());
    for n in 1..=MORE_RESTARTS {
        assert_eq!(next(&pc.dir, true), Next::Restart(n));
    }
    assert_eq!(next(&pc.dir, true), Next::Stop);
    assert_eq!(next(&pc.dir, true), Next::Done, "stopped for good");
    let mut reports = vec![SettingReport {
        setting_type: "desktop.startup_install@1".into(),
        id: "x".into(),
        scope: Default::default(),
        state: SettingState::Applied,
        detail: None,
    }];
    pc.sys
        .reg_set(PENDING, "x", &crate::sys::RegValue::Dword(1))
        .unwrap();
    report(&pc.dir, &pc.sys, &mut reports);
    assert!(reports[0]
        .detail
        .as_deref()
        .unwrap()
        .contains("not restarted again"));
    // The flag went away: nothing to report any more.
    save_chain(&pc.dir, &Chain::default());
    assert_eq!(next(&pc.dir, false), Next::Done);
    assert_eq!(chain(&pc.dir), None);
}

/// A required app with this version in the policy, and the setting with `at_every_start`.
fn requires(pc: &mut Pc, version: &str) {
    pc.extra = vec![
        (
            "desktop.startup_install@1",
            json!({"at_every_start": true, "restart": "automatic"}),
        ),
        (
            "desktop.applications@1",
            json!({"name": "Editor", "action": "install", "format": "exe", "version": version,
                "install_args": ["/S"], "display_name": "Editor",
                "mdm": {"sha256": "d".repeat(64), "local_path": r"C:\cache\editor.exe"}}),
        ),
    ];
}

/// The part of a round at the start of the computer that decides what installs; what is shown.
fn begins(pc: &Pc) -> Option<Vec<String>> {
    let m = pc.policy();
    let r = covers(&pc.dir, &pc.sys, &m, "b", false).expect("nobody is signed in");
    set_running(Some(Running::hidden(&r, r.at_every_start)));
    required(&pc.dir, &pc.sys, &m, &pc.applied);
    running(Utc::now()).map(|v| v.names)
}

#[test]
fn every_start_shows_only_what_the_policy_requires_and_is_missing() {
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let mut pc = Pc::new();
    pc.sys.desktops.lock().unwrap().clear();
    requires(&mut pc, "2.0");
    pc.lists(Some("found:2.0"));
    assert_eq!(begins(&pc), None, "nothing to install, nothing to see");
    assert!(hidden() && !before_anyone(&pc.sys));
    // Missing, or in another version; the offer of the store isn't required.
    pc.lists(Some("found:1.0"));
    assert_eq!(begins(&pc).unwrap(), ["Editor"]);
    assert!(before_anyone(&pc.sys), "business hours hold nothing now");
    assert!(running(Utc::now()).unwrap().required);
    // Its download shows before the installation starts.
    let sha = "d".repeat(64);
    crate::progress::set(
        &sha,
        mdm_core::local::InstallPhase::Downloading,
        5,
        Some(10),
    );
    let v = running(Utc::now()).unwrap();
    assert_eq!(v.current.as_deref(), Some("Editor"));
    assert_eq!(v.progress.unwrap().percent(), Some(50));
    crate::progress::clear(&sha);
    // Someone signed in while the policy came: nothing covers their desktop.
    pc.sys.desktops.lock().unwrap().push(1);
    assert!(!before_anyone(&pc.sys));
    let m = pc.policy();
    let r = rules(&m).unwrap();
    set_running(Some(Running::hidden(&r, true)));
    required(&pc.dir, &pc.sys, &m, &pc.applied);
    assert_eq!(running(Utc::now()), None);
    set_running(None);
}

#[test]
fn an_account_that_signs_in_by_itself_is_covered_only_right_after_the_start() {
    let mut pc = Pc::new();
    requires(&mut pc, "2.0");
    let m = pc.policy();
    let covered = |resumed| covers(&pc.dir, &pc.sys, &m, "b", resumed).is_some();
    let now = Utc::now().timestamp() as u64;
    pc.start(now - 30);
    assert!(!covered(false), "a person signed in");
    let key = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
    pc.sys
        .reg_set(key, "AutoAdminLogon", &RegValue::String("1".into()))
        .unwrap();
    assert!(covered(false));
    assert!(!covered(true), "woken up with somebody's desktop");
    pc.start(now - 3600);
    assert!(!covered(false), "somebody may work there");
    pc.start(now - 30);
    pc.sys.desktops.lock().unwrap().push(2);
    assert!(!covered(false), "a second person");
}

#[test]
fn what_never_installs_holds_up_three_starts_at_most() {
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let mut pc = Pc::new();
    pc.sys.desktops.lock().unwrap().clear();
    requires(&mut pc, "2.0");
    pc.lists(None);
    for _ in 0..MAX_TRIES {
        assert!(begins(&pc).is_some());
    }
    assert_eq!(begins(&pc), None);
    assert_eq!(begins(&pc), None);
    // Another version is another try.
    requires(&mut pc, "2.1");
    assert!(begins(&pc).is_some());
    set_running(None);
}

#[test]
fn a_required_app_that_needs_a_restart_gets_it() {
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let mut pc = Pc::new();
    pc.sys.desktops.lock().unwrap().clear();
    requires(&mut pc, "2.0");
    pc.lists(None);
    begins(&pc).unwrap();
    pc.sys.answer(r"C:\cache\editor.exe", 1604, "");
    crate::plugins::apply_all(
        &crate::plugins::all(),
        &pc.sys,
        &pc.policy(),
        &mut pc.applied.clone(),
    );
    assert!(now_running().as_ref().unwrap().wants_restart);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    // It waits for Windows to go down, which this one never does.
    rt.block_on(async {
        let m = pc.policy();
        let _ =
            tokio::time::timeout(StdDuration::from_millis(200), again(&pc.dir, &pc.sys, &m)).await;
    });
    assert!(pc
        .sys
        .ran()
        .iter()
        .any(|c| c.starts_with("shutdown.exe /r")));
    assert_eq!(chain(&pc.dir).unwrap().more, 1);
    set_running(None);
}

#[test]
fn a_start_that_only_asks_for_more_restarts_has_a_full_bar_and_gives_up_the_flag_windows_drops() {
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let mut pc = Pc::new();
    pc.sys.desktops.lock().unwrap().clear();
    pc.extra = vec![(
        "desktop.startup_install@1",
        json!({"restart": "automatic", "before_sign_in": true}),
    )];
    // The first further restart is over, and nothing is left to install.
    let more = Chain {
        names: vec!["Tool".into()],
        more: 1,
        ..Chain::default()
    };
    save_chain(&pc.dir, &more);
    let mut run = Running::hidden(&rules(&pc.policy()).unwrap(), false);
    run.view.names = vec!["Tool".into()];
    run.show(Utc::now());
    set_running(Some(run));
    assert_eq!(running(Utc::now()).unwrap().done, 1);
    let restarts = |pc: &Pc| {
        let all = pc.sys.ran();
        all.iter()
            .filter(|c| c.starts_with("shutdown.exe /r"))
            .count()
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let flag = || {
        pc.sys
            .reg_set(PENDING, "x", &crate::sys::RegValue::Dword(1))
            .unwrap();
    };
    // Windows takes its flag away soon after the start: no restart.
    flag();
    rt.block_on(async {
        let m = pc.policy();
        let gone = async {
            tokio::time::sleep(StdDuration::from_millis(25)).await;
            pc.sys.registry.lock().unwrap().clear();
        };
        let work = tokio::time::timeout(StdDuration::from_secs(2), again(&pc.dir, &pc.sys, &m));
        let _ = tokio::join!(work, gone);
    });
    assert_eq!(restarts(&pc), 0);
    // It stays: another one.
    save_chain(&pc.dir, &more);
    flag();
    rt.block_on(async {
        let m = pc.policy();
        let _ = tokio::time::timeout(StdDuration::from_secs(1), again(&pc.dir, &pc.sys, &m)).await;
    });
    assert_eq!(chain(&pc.dir).unwrap().more, 2);
    assert_eq!(restarts(&pc), 1);
    set_running(None);
}
