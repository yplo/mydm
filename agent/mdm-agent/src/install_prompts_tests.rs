// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Tests of `install_prompts.rs`: who is asked, what an answer does, and that every wait ends.

use super::*;
use crate::sys::FakeSys;
use mdm_core::update_schedule::Schedule as Setting;

const ME: &str = "session:1";
const APP: &str = "zoom:2.0";

struct Pc {
    dir: PathBuf,
    sys: FakeSys,
    now: DateTime<Utc>,
}

impl Drop for Pc {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// One round's view with facts given directly: activity and trays are shared by the whole process.
impl Pc {
    fn new(people: &[u32]) -> Pc {
        let sys = FakeSys::new(Platform::Windows);
        *sys.boot.lock().unwrap() = Some(100);
        *sys.desktops.lock().unwrap() = people.to_vec();
        Pc {
            dir: std::env::temp_dir().join(format!("mydm-prompts-{}", uuid::Uuid::now_v7())),
            sys,
            now: Utc::now(),
        }
    }
    fn gate(&self, in_use: bool) -> Gate {
        let v = json!({});
        {
            let _l = lock();
            let mut k = read(&self.dir);
            k.rules = Some(v.clone());
            write(&self.dir, &k);
        }
        let people = people(&self.sys);
        Gate {
            dir: self.dir.clone(),
            rules: Some(Prompts::from_value(&v)),
            now: self.now,
            facts: Facts {
                in_use: Some(in_use && !people.is_empty()),
                ..Facts::default()
            },
            busy: false,
            can_ask: true,
            people,
            met: Mutex::default(),
        }
    }
    /// A round that comes to the update of one app: why it waits.
    fn app(&self, g: Gate, schedule: Schedule) -> Option<String> {
        let g = Arc::new(g);
        let why = {
            let _s = crate::schedule::enter(Arc::new(schedule));
            let _p = enter(g.clone());
            held_app(APP, "Zoom", false)
        };
        g.finish();
        why
    }
    fn restart(&self, g: Gate, schedule: &Schedule) -> Option<String> {
        let r = crate::schedule::restart_round_asking(&self.dir, &self.sys, schedule, Some(&g));
        g.finish();
        r
    }
    fn prompt(&self) -> Option<UpdatePrompt> {
        prompt_for(&self.dir, &self.sys, ME, self.now)
    }
    fn say(&self, id: &str, what: &str, later: Option<&str>) -> Result<(), &'static str> {
        self.say_as(ME, id, what, later, false)
    }
    fn say_as(
        &self,
        who: &str,
        id: &str,
        what: &str,
        later: Option<&str>,
        others_ok: bool,
    ) -> Result<(), &'static str> {
        let a = Answer {
            id,
            answer: what,
            later,
            others_ok,
            by: Some("ann".into()),
        };
        answer(&self.dir, &self.sys, who, &a, self.now).map_err(|(code, _)| code)
    }
    fn after(&mut self, d: Duration) {
        self.now += d;
    }
    fn events(&self) -> Vec<String> {
        pending_events(&self.dir)
            .into_iter()
            .map(|e| e.event_type)
            .collect()
    }
}

fn open(now: DateTime<Utc>) -> Schedule {
    Schedule::with(None, Activity::default(), now, 0)
}

#[test]
fn an_update_asks_while_the_pc_is_in_use_and_installs_when_told() {
    let pc = Pc::new(&[1]);
    let why = pc.app(pc.gate(true), open(pc.now)).unwrap();
    assert!(why.starts_with("waiting for the person"), "{why}");
    let p = pc.prompt().unwrap();
    assert_eq!(
        (p.names, p.restart, p.snoozes_left),
        (vec!["Zoom".into()], false, 3)
    );
    assert_eq!(p.deadline, Some(pc.now + Duration::hours(72)));
    assert!(p.later.iter().any(|l| l.kind == "one_hour"));
    pc.say(&p.id, "now", None).unwrap();
    assert_eq!(pc.prompt(), None, "answered");
    assert_eq!(pc.app(pc.gate(true), open(pc.now)), None);
    assert_eq!(pc.events(), [rules::EVENT_SHOWN, rules::EVENT_ANSWERED]);
    let sent = pending_events(&pc.dir);
    assert_eq!(sent[1].data["by"], "ann");
    events_sent(&pc.dir, &sent);
    assert!(pc.events().is_empty());
}

#[test]
fn an_idle_pc_or_one_nobody_is_signed_in_to_updates_quietly() {
    let pc = Pc::new(&[1]);
    assert_eq!(pc.app(pc.gate(false), open(pc.now)), None);
    let pc = Pc::new(&[]);
    assert_eq!(pc.app(pc.gate(true), open(pc.now)), None);
    assert!(pc.events().is_empty());
}

#[test]
fn a_critical_app_asks_nobody() {
    let pc = Pc::new(&[1]);
    let _p = enter(Arc::new(pc.gate(true)));
    assert_eq!(held_app(APP, "Zoom", true), None);
    assert!(held_app(APP, "Zoom", false).is_some());
}

#[test]
fn later_holds_it_and_three_times_are_the_most() {
    let mut pc = Pc::new(&[1]);
    for left in [3, 2, 1] {
        pc.app(pc.gate(true), open(pc.now)).unwrap();
        let p = pc.prompt().unwrap();
        assert_eq!(p.snoozes_left, left);
        pc.say(&p.id, "later", Some("one_hour")).unwrap();
        // Shown as put off at once, and a second answer comes too late.
        assert_eq!(
            pc.prompt().unwrap().snoozed_until,
            Some(pc.now + Duration::hours(1))
        );
        assert_eq!(pc.say(&p.id, "later", Some("one_hour")), Err("gone"));
        // Also while nobody uses the PC.
        assert!(pc.app(pc.gate(false), open(pc.now)).is_some());
        assert!(!tick(&pc.dir, &pc.sys, pc.now));
        pc.after(Duration::minutes(61));
        assert!(tick(&pc.dir, &pc.sys, pc.now), "the snooze is over");
        assert!(!tick(&pc.dir, &pc.sys, pc.now), "asked for once");
    }
    pc.app(pc.gate(true), open(pc.now)).unwrap();
    let p = pc.prompt().unwrap();
    assert!(p.later.is_empty());
    assert_eq!(pc.say(&p.id, "later", Some("one_hour")), Err("gone"));
    assert_eq!(pc.say(&p.id, "perhaps", None), Err("bad_request"));
}

#[test]
fn the_deadline_counts_down_and_then_goes_ahead() {
    let mut pc = Pc::new(&[1]);
    pc.app(pc.gate(true), open(pc.now)).unwrap();
    pc.after(Duration::hours(72));
    // The PC was off meanwhile: the countdown still comes first.
    let why = pc.app(pc.gate(true), open(pc.now)).unwrap();
    assert!(why.starts_with("counting down"), "{why}");
    let p = pc.prompt().unwrap();
    assert_eq!(p.countdown_until, Some(pc.now + Duration::minutes(15)));
    assert!(p.later.is_empty());
    // The service may restart meanwhile: everything is in the file.
    pc.after(Duration::minutes(16));
    assert!(tick(&pc.dir, &pc.sys, pc.now));
    assert_eq!(pc.app(pc.gate(true), open(pc.now)), None);
    assert!(pc.events().contains(&rules::EVENT_DEADLINE.to_string()));
}

#[test]
fn an_old_question_and_somebody_elsewhere_change_nothing() {
    let pc = Pc::new(&[1]);
    pc.app(pc.gate(true), open(pc.now)).unwrap();
    let old = pc.prompt().unwrap().id;
    assert_eq!(
        pc.say_as("session:7", &old, "now", None, true),
        Err("refused")
    );
    assert_eq!(pc.say_as("local", &old, "now", None, true), Err("refused"));
    assert_eq!(prompt_for(&pc.dir, &pc.sys, "session:7", pc.now), None);
    // A restart joins: that question was about something else.
    crate::schedule::request_restart(&pc.dir, pc.now);
    let g = pc.gate(true);
    g.meet(APP);
    assert!(pc.restart(g, &open(pc.now)).is_some());
    let p = pc.prompt().unwrap();
    assert!(p.restart && p.names == ["Zoom"]);
    assert_ne!(p.id, old);
    assert_eq!(pc.say(&old, "now", None), Err("gone"));
}

#[test]
fn a_restart_waits_for_the_answer_and_tells_about_others() {
    let pc = Pc::new(&[1, 2]);
    crate::schedule::request_restart(&pc.dir, pc.now);
    // Also while the PC isn't in use: open work would be lost.
    let why = pc.restart(pc.gate(false), &open(pc.now)).unwrap();
    assert!(why.starts_with("waiting for the person"), "{why}");
    let p = pc.prompt().unwrap();
    assert!(p.restart && p.others_signed_in);
    assert_eq!(pc.say(&p.id, "now", None), Err("others"));
    pc.say_as(ME, &p.id, "now", None, true).unwrap();
    assert_eq!(
        pc.restart(pc.gate(false), &open(pc.now)).as_deref(),
        Some("restart in 1 min")
    );
    assert_eq!(pc.prompt(), None);
    // Asked for once: nothing is left for the next one.
    assert!(read(&pc.dir).state.accepted.is_empty());
}

#[test]
fn a_restart_with_nobody_signed_in_asks_nobody() {
    let pc = Pc::new(&[]);
    crate::schedule::request_restart(&pc.dir, pc.now);
    assert_eq!(
        pc.restart(pc.gate(false), &open(pc.now)).as_deref(),
        Some("restart in 1 min")
    );
    assert!(pc.events().is_empty());
}

#[test]
fn without_a_tray_the_system_warns_before_the_restart() {
    let mut pc = Pc::new(&[1]);
    crate::schedule::request_restart(&pc.dir, pc.now);
    let deaf = |pc: &Pc| Gate {
        can_ask: false,
        ..pc.gate(true)
    };
    assert!(pc.restart(deaf(&pc), &open(pc.now)).is_some());
    assert!(pc.events().is_empty(), "nobody was shown anything");
    pc.after(Duration::hours(72));
    assert_eq!(
        pc.restart(deaf(&pc), &open(pc.now)).as_deref(),
        Some("restart in 15 min")
    );
    assert!(pc.sys.ran().iter().any(|r| r.contains("/t 900")));
}

#[test]
fn the_schedule_comes_first_and_a_pc_in_use_is_asked() {
    let v = json!({"business_hours": [{"days": ["mon"], "start": "08:00", "end": "18:00"}], "max_deferral_hours": 24});
    let at = |pc: &Pc, minute: u32, act: Activity| {
        Schedule::with(Some(Setting::from_value(&v)), act, pc.now, minute)
    };
    let using = Activity {
        idle_secs: Some(0),
        on_battery: Some(true),
        ..Activity::default()
    };
    let pc = Pc::new(&[1]);
    let why = pc
        .app(pc.gate(true), at(&pc, 9 * 60, using.clone()))
        .unwrap();
    assert!(why.starts_with("held: business hours"), "{why}");
    assert_eq!(pc.prompt(), None);
    assert!(read(&pc.dir).state.first.is_none(), "no deadline yet");
    // In the evening the schedule would hold it for a PC in use: the person is asked instead.
    let why = pc
        .app(pc.gate(true), at(&pc, 19 * 60, using.clone()))
        .unwrap();
    assert!(why.starts_with("waiting for the person"), "{why}");
    // The next morning nobody is asked, but the deadline stays.
    let first = read(&pc.dir).state.first;
    pc.app(pc.gate(true), at(&pc, 9 * 60, using.clone()))
        .unwrap();
    assert_eq!(pc.prompt(), None);
    assert_eq!(read(&pc.dir).state.first, first);
    // A call holds it too.
    let call = Activity {
        call: Some(true),
        ..using
    };
    let why = pc.app(pc.gate(true), at(&pc, 19 * 60, call)).unwrap();
    assert!(why.starts_with("held: a call is on"), "{why}");
}

#[test]
fn the_schedules_longest_wait_starts_the_countdown() {
    let mut pc = Pc::new(&[1]);
    let v = json!({"max_deferral_hours": 1});
    let using = Activity {
        idle_secs: Some(0),
        ..Activity::default()
    };
    let s = Schedule::with(Some(Setting::from_value(&v)), using, pc.now, 0);
    // `advanced` copies the held-since records, so this look has to make them first.
    assert!(!s.check(Scheduled::App, APP, false).goes());
    let next = s.advanced(Duration::minutes(61));
    pc.after(Duration::minutes(61));
    let why = pc.app(pc.gate(true), next).unwrap();
    assert!(why.starts_with("counting down"), "{why}");
}

#[test]
fn a_presentation_is_not_disturbed_but_the_deadline_runs() {
    let pc = Pc::new(&[1]);
    let g = Gate {
        busy: true,
        ..pc.gate(true)
    };
    assert!(pc.app(g, open(pc.now)).is_some());
    assert_eq!(pc.prompt(), None);
    assert_eq!(read(&pc.dir).state.first, Some(pc.now));
    assert!(pc.events().is_empty());
}

#[test]
fn a_clock_set_back_and_a_dropped_setting_leave_no_wait() {
    let mut pc = Pc::new(&[1]);
    pc.app(pc.gate(true), open(pc.now)).unwrap();
    let id = pc.prompt().unwrap().id;
    pc.say(&id, "later", Some("four_hours")).unwrap();
    pc.after(-Duration::days(300));
    pc.app(pc.gate(true), open(pc.now)).unwrap();
    let until = pc.prompt().unwrap().snoozed_until.unwrap();
    assert_eq!(until, pc.now + Duration::hours(4));
    // The policy drops the setting: nothing waits, the events are still sent.
    let none = MergedPolicy {
        settings: vec![],
        overridden: vec![],
    };
    let g = Gate::load(&pc.dir, &pc.sys, &none, pc.now);
    assert!(!g.asks());
    assert_eq!(pc.prompt(), None);
    assert_eq!(pc.events().len(), 2);
    events_sent(&pc.dir, &pending_events(&pc.dir));
    assert!(!path(&pc.dir).exists());
}

#[test]
fn what_a_round_does_not_come_to_is_hidden_but_not_forgotten() {
    let mut pc = Pc::new(&[1]);
    pc.app(pc.gate(true), open(pc.now)).unwrap();
    let first = read(&pc.dir).state.first;
    pc.after(Duration::hours(1));
    pc.gate(true).finish();
    assert_eq!(pc.prompt(), None);
    assert_eq!(read(&pc.dir).state.first, first);
    pc.after(Duration::hours(FORGET_HOURS));
    pc.gate(true).finish();
    assert_eq!(read(&pc.dir).state, State::default());
}
