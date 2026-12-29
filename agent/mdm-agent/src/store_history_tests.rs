// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Tests of `store_history.rs`: rounds as the plugins report them, and what the history says.

use super::*;
use crate::sys::FakeSys;
use mdm_core::policy::{MergedSetting, Setting};
use mdm_core::Platform;
use serde_json::json;

const STORE: &str = "desktop.store_app@1";
const APPS: &str = "desktop.applications@1";

struct Pc {
    dir: PathBuf,
    sys: FakeSys,
    now: DateTime<Utc>,
    applied: BTreeMap<String, Value>,
    settings: Vec<(&'static str, &'static str, Value)>,
}

impl Drop for Pc {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn key(t: &str, id: &str) -> String {
    format!("{}#{id}", t.split('@').next().unwrap())
}

/// A record of the applications plugin.
fn found(version: Option<&str>, by_agent: bool) -> Value {
    json!({"installed_version": version, "installed_by_agent": by_agent, "origin": null})
}

impl Pc {
    fn new(settings: Vec<(&'static str, &'static str, Value)>) -> Pc {
        let dir = std::env::temp_dir().join(format!("mydm-history-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        Pc {
            dir,
            sys: FakeSys::new(Platform::Windows),
            now: "2026-12-25T08:00:00Z".parse().unwrap(),
            applied: BTreeMap::new(),
            settings,
        }
    }

    fn policy(&self) -> MergedPolicy {
        MergedPolicy {
            settings: self
                .settings
                .iter()
                .map(|(t, id, v)| MergedSetting {
                    setting: serde_json::from_value::<Setting>(
                        json!({"type": t, "id": id, "value": v}),
                    )
                    .unwrap(),
                    policy_id: uuid::Uuid::nil(),
                    policy_version: 1,
                    priority: 0,
                })
                .collect(),
            overridden: vec![],
        }
    }

    /// One round, an hour after the last: each setting's record and how it reported.
    fn round(
        &mut self,
        did: &[(&str, &str, Value, SettingState, Option<&str>)],
        marked: &[&str],
    ) -> Vec<String> {
        self.now += chrono::Duration::hours(1);
        let merged = self.policy();
        let before = Before::note(&self.sys, &merged, &self.applied, self.now);
        let mut reports = vec![];
        for (t, id, rec, state, detail) in did {
            if rec.is_null() {
                self.applied.remove(&key(t, id));
            } else {
                self.applied.insert(key(t, id), rec.clone());
            }
            reports.push(SettingReport {
                setting_type: t.to_string(),
                id: id.to_string(),
                scope: Default::default(),
                state: *state,
                detail: detail.map(String::from),
            });
        }
        let marked: Vec<String> = marked.iter().map(|m| m.to_string()).collect();
        let round = Round {
            before,
            merged: &merged,
            applied: &self.applied,
            reports: &reports,
            marked: &marked,
        };
        record(&self.dir, &self.sys, round, self.now);
        self.says()
    }

    fn says(&self) -> Vec<String> {
        entries(&self.dir, true)
            .into_iter()
            .map(|e| {
                format!(
                    "{:?} {} {}<{}{}",
                    e.action,
                    e.name,
                    e.version.unwrap_or_default(),
                    e.from_version.unwrap_or_default(),
                    if e.required { " required" } else { "" }
                )
            })
            .collect()
    }
}

use SettingState::{Applied as Done, Compliant, Failed, Pending};

fn zip() -> Pc {
    Pc::new(vec![(
        STORE,
        "7zip",
        json!({"name": "7-Zip", "version": "24.09"}),
    )])
}

#[test]
fn an_app_is_installed_updated_and_removed() {
    let mut pc = zip();
    let id = "7zip";
    assert!(pc
        .round(&[(STORE, id, found(None, false), Compliant, None)], &[])
        .is_empty());
    // Asked for, still downloading, then there.
    pc.round(&[(STORE, id, found(None, false), Pending, None)], &[id]);
    let r = pc.round(
        &[(STORE, id, found(Some("24.08"), true), Done, None)],
        &[id],
    );
    assert_eq!(r, ["Installed 7-Zip 24.08<"]);
    // Nothing new: nothing written.
    pc.round(
        &[(STORE, id, found(Some("24.08"), true), Compliant, None)],
        &[],
    );
    // It updated itself.
    let r = pc.round(
        &[(STORE, id, found(Some("24.09"), true), Compliant, None)],
        &[],
    );
    assert_eq!(r[1..], ["Updated 7-Zip 24.09<24.08"]);
    // Somebody removed it by hand.
    let r = pc.round(&[(STORE, id, found(None, true), Compliant, None)], &[]);
    assert_eq!(r[2..], ["Removed 7-Zip 24.09<"]);
    // And installed again: the same version as before is an entry of its own.
    let r = pc.round(
        &[(STORE, id, found(Some("24.09"), true), Done, None)],
        &[id],
    );
    assert_eq!(r[3..], ["Installed 7-Zip 24.09<"]);
}

#[test]
fn what_was_there_before_is_no_entry() {
    let mut pc = zip();
    let there = found(Some("23.01"), false);
    assert!(pc
        .round(&[(STORE, "7zip", there, Compliant, None)], &[])
        .is_empty());
    // The first round of an agent that keeps a history, and it updates an app right away.
    let mut pc = zip();
    pc.applied
        .insert(key(STORE, "7zip"), found(Some("24.08"), true));
    let r = pc.round(
        &[(STORE, "7zip", found(Some("24.09"), true), Done, None)],
        &["7zip"],
    );
    assert_eq!(r, ["Updated 7-Zip 24.09<24.08"]);
    // A new device installs in its first round.
    let mut pc = zip();
    let r = pc.round(
        &[(STORE, "7zip", found(Some("24.09"), true), Done, None)],
        &["7zip"],
    );
    assert_eq!(r, ["Installed 7-Zip 24.09<"]);
}

#[test]
fn failures_once_unless_asked_again() {
    let mut pc = Pc::new(vec![
        (STORE, "7zip", json!({"name": "7-Zip", "version": "24.09"})),
        (APPS, "vlc", json!({"name": "VLC", "version": "3.0.21"})),
    ]);
    let fails = |marked: &[&str], pc: &mut Pc| {
        pc.round(
            &[
                (STORE, "7zip", found(None, false), Failed, Some("disk full")),
                (APPS, "vlc", found(None, false), Failed, Some("exited 1603")),
            ],
            marked,
        )
        .len()
    };
    assert_eq!(fails(&["7zip"], &mut pc), 2);
    // The required app is tried in every round; nobody asked for the other one.
    assert_eq!(fails(&[], &mut pc), 2);
    assert_eq!(fails(&["7zip"], &mut pc), 3);
    let all = entries(&pc.dir, true);
    assert_eq!(all[0].detail.as_deref(), Some("disk full"));
    assert_eq!(all[1].version.as_deref(), Some("3.0.21"));
    assert!(all[1].required);
    // Hidden settings: only what people chose themselves.
    assert_eq!(entries(&pc.dir, false).len(), 2);
}

#[test]
fn a_required_app_whose_retry_waits_says_why_it_failed() {
    use mdm_core::local::StoreState;
    let vlc = |version: &str| (APPS, "vlc", json!({"name": "VLC", "version": version}));
    let mut pc = Pc::new(vec![vlc("3.0.21")]);
    let gone = || found(None, false);
    pc.round(
        &[(APPS, "vlc", gone(), Failed, Some("installer exited 1618"))],
        &[],
    );
    // Tried again: one entry, with the reason of the last try.
    pc.round(
        &[(APPS, "vlc", gone(), Failed, Some("installer exited 1603"))],
        &[],
    );
    // The next try waits for the server's approval: the report no longer says that it failed.
    let held = "version 3.0.21: waiting for the server";
    pc.round(&[(APPS, "vlc", gone(), Pending, Some(held))], &[]);
    let shown = |pc: &Pc, state| {
        let mut st = crate::state::State::default_for_tests();
        st.last_settings = vec![SettingReport {
            setting_type: APPS.into(),
            id: "vlc".into(),
            scope: Default::default(),
            state,
            detail: Some(held.into()),
        }];
        let merged = pc.policy();
        let apps = crate::appstore::list_required(&st, &merged, &pc.dir);
        let page = mdm_core::store::page(apps, "", None, Default::default(), 0, 50);
        page.apps.into_iter().next().unwrap()
    };
    assert_eq!(entries(&pc.dir, true).len(), 1);
    let a = shown(&pc, Pending);
    assert_eq!((a.state, a.retry_waits), (StoreState::Failed, true));
    assert_eq!(a.detail.as_deref(), Some("installer exited 1603"));
    assert_eq!(a.reason.unwrap().values["code"], "1603");
    // It fails again: that report's own reason.
    let a = shown(&pc, Failed);
    assert_eq!((a.state, a.retry_waits), (StoreState::Failed, false));
    // Another version was never tried.
    pc.settings = vec![vlc("3.0.22")];
    let a = shown(&pc, Pending);
    assert_eq!((a.state, a.detail), (StoreState::Available, None));
}

#[test]
fn two_settings_of_one_app_make_one_entry() {
    let app = json!({"app_id": "5d7c0000-0000-4000-8000-000000000001"});
    let mut pc = Pc::new(vec![
        (STORE, "7zip", json!({"name": "7-Zip", "mdm": app})),
        (
            "desktop.app_upgrade@1",
            "up",
            json!({"name": "7-Zip (x64)", "mdm": app}),
        ),
    ]);
    let both = |a: &str, b: &str| {
        [
            (STORE, "7zip", found(Some(a), true), Compliant, None),
            (
                "desktop.app_upgrade@1",
                "up",
                found(Some(b), false),
                Done,
                None,
            ),
        ]
    };
    pc.round(&both("24.08", "24.08"), &[]);
    // The store's setting looked before the other one updated the app.
    pc.round(&both("24.08", "24.09"), &[]);
    let r = pc.round(&both("24.09", "24.09"), &[]);
    assert_eq!(r, ["Updated 7-Zip (x64) 24.09<24.08 required"]);
}

#[test]
fn an_update_with_another_product_code_is_no_removal() {
    let mut pc = Pc::new(vec![(APPS, "vlc", json!({"name": "VLC"}))]);
    pc.round(
        &[(APPS, "vlc", found(Some("3.0.20"), true), Compliant, None)],
        &[],
    );
    let mut waits = found(None, true);
    waits["updating_from_product_code"] = json!("{1}");
    assert!(pc
        .round(&[(APPS, "vlc", waits, Pending, None)], &[])
        .is_empty());
    let r = pc.round(
        &[(APPS, "vlc", found(Some("3.0.21"), true), Done, None)],
        &[],
    );
    assert_eq!(r, ["Updated VLC 3.0.21<3.0.20 required"]);
}

#[test]
fn a_dropped_setting_removes_only_what_it_uninstalled() {
    let mut pc = Pc::new(vec![
        (APPS, "vlc", json!({"name": "VLC"})),
        (APPS, "git", json!({"name": "Git"})),
    ]);
    let mut undone = found(Some("3.0.21"), true);
    undone["uninstall_on_removal"] = json!(true);
    pc.round(
        &[
            (APPS, "vlc", undone, Compliant, None),
            (APPS, "git", found(Some("2.47"), true), Compliant, None),
        ],
        &[],
    );
    pc.settings.clear();
    // Not undone yet: its record is still there.
    assert!(pc.round(&[], &[]).is_empty());
    pc.applied.clear();
    assert_eq!(pc.round(&[], &[]), ["Removed VLC 3.0.21< required"]);
    assert_eq!(pc.round(&[], &[]).len(), 1);
}

#[test]
fn a_setting_that_removes_an_app_says_so() {
    let gone = json!({"name": "ripgrep", "action": "remove"});
    let mut pc = Pc::new(vec![(
        "windows.archive_app@1",
        "rg",
        json!({"name": "ripgrep"}),
    )]);
    let t = "windows.archive_app@1";
    let r = pc.round(&[(t, "rg", found(Some("14.1"), true), Done, None)], &[]);
    assert_eq!(r, ["Installed ripgrep 14.1< required"]);
    pc.settings[0].2 = gone;
    // This plugin keeps no record of what it removed.
    let r = pc.round(&[(t, "rg", Value::Null, Done, None)], &[]);
    assert_eq!(r[1..], ["Removed ripgrep 14.1< required"]);
}

#[test]
fn drivers_that_were_asked_for() {
    let d = |id: &str| {
        json!({"update_id": id, "title": "VMware SVGA 3D", "class": "Display",
                                 "version": "9.17.11.4", "action": "optional"})
    };
    let t = "windows.driver_updates@1";
    let mut pc = Pc::new(vec![(t, "d", json!({"drivers": [d("aa"), d("bb")]}))]);
    let r = pc.round(
        &[(t, "d", json!({}), Failed, Some("aa: exited 1"))],
        &["driver:aa"],
    );
    assert_eq!(r, ["Failed VMware SVGA 3D 9.17.11.4<"]);
    let done = json!({"installed": {"aa": {"before_version": "9.17.9.7"}}});
    let r = pc.round(&[(t, "d", done.clone(), Done, None)], &["driver:aa"]);
    assert_eq!(r[1..], ["Updated VMware SVGA 3D 9.17.11.4<9.17.9.7"]);
    assert_eq!(pc.round(&[(t, "d", done, Compliant, None)], &[]).len(), 2);
    let last = entries(&pc.dir, true).pop().unwrap();
    assert_eq!(
        (last.id.as_str(), last.kind.as_deref()),
        ("driver:aa", Some("driver"))
    );
    // Its picture stays when no policy names the driver any more, also for an entry without one.
    assert_eq!(last.icon.as_deref(), Some("graphics_card"));
    assert_eq!(icon_of(&pc.dir, "driver:aa"), Some("graphics_card".into()));
    let mut book = load(&pc.dir);
    book.entries.iter_mut().for_each(|k| k.entry.icon = None);
    std::fs::write(file(&pc.dir), serde_json::to_vec(&book).unwrap()).unwrap();
    assert_eq!(icon_of(&pc.dir, "driver:aa"), Some("graphics_card".into()));
    assert_eq!(icon_of(&pc.dir, "driver:never"), None);
}

#[test]
fn a_year_is_kept() {
    let mut pc = zip();
    pc.round(&[(STORE, "7zip", found(None, false), Compliant, None)], &[]);
    pc.round(
        &[(STORE, "7zip", found(Some("1"), true), Done, None)],
        &["7zip"],
    );
    pc.now += chrono::Duration::days(364);
    let r = pc.round(
        &[(STORE, "7zip", found(Some("2"), true), Done, None)],
        &["7zip"],
    );
    assert_eq!(r.len(), 2);
    pc.now += chrono::Duration::days(1);
    let r = pc.round(
        &[(STORE, "7zip", found(Some("2"), true), Compliant, None)],
        &[],
    );
    assert_eq!(r, ["Updated 7-Zip 2<1"]);
}

#[test]
fn leaving_mydm_forgets_the_history() {
    let mut pc = zip();
    pc.round(&[(STORE, "7zip", found(None, false), Compliant, None)], &[]);
    let r = pc.round(
        &[(STORE, "7zip", found(Some("1"), true), Done, None)],
        &["7zip"],
    );
    assert_eq!(r.len(), 1);
    crate::state::Store::new(&pc.dir).clear().unwrap();
    assert!(entries(&pc.dir, true).is_empty());
}

#[test]
fn what_windows_says_about_its_updates() {
    use crate::store_updates::{Did, Past};
    let pc = zip();
    let mut book = Book::default();
    let p = |days: i64, did: Did, kb: &str| Past {
        at: pc.now - chrono::Duration::days(days),
        did,
        id: format!("update:kb{kb}"),
        name: "Monthly".into(),
        kb: Some(kb.into()),
        icon: "security_update",
        detail: (did == Did::Failed).then(|| "error".into()),
        ours: false,
        definitions: kb == "2267602",
    };
    let mut past = vec![
        p(1, Did::Installed, "2267602"),
        p(2, Did::Installed, "5"),
        p(3, Did::Failed, "5"),
        p(4, Did::Failed, "5"),
        p(400, Did::Installed, "4"),
    ];
    let said = |b: &Book| -> Vec<String> {
        let one =
            |e: &HistoryEntry| format!("{:?} {} {}", e.action, e.id, (pc.now - e.at).num_days());
        b.entries.iter().map(|k| one(&k.entry)).collect()
    };
    let once = ["Failed update:kb5 4", "Installed update:kb5 2"];
    windows_updates(&mut book, &past, pc.now);
    assert_eq!(said(&book), once);
    // Read again: nothing twice; then only what is new.
    windows_updates(&mut book, &past, pc.now);
    assert_eq!(said(&book), once);
    past.insert(0, p(0, Did::Removed, "5"));
    windows_updates(&mut book, &past, pc.now);
    assert_eq!(said(&book)[2..], ["Removed update:kb5 0"]);
    let e = &book.entries[0].entry;
    assert_eq!(e.version.as_deref(), Some("KB5"));
    assert_eq!(e.icon.as_deref(), Some("security_update"));
}
