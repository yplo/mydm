// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `windows.mapped_drives@1` (docs/design/windows-group-policy-without-a-domain.md, contract §74).
//!
//! A drive letter for a share belongs to one sign-in session, so the service connects nothing: it
//! checks the setting, hands the drives to the tray in `Status::mapped_drives` and reports what
//! the trays say. A share that doesn't answer, or that refuses somebody, is no failed setting. The
//! service never touches the shares and no credential is involved.

use crate::plugins::{Applied, Plugin};
use crate::sys::Sys;
use mdm_core::mapped_drives::{self, DriveReport, DriveState, MappedDrive};
use mdm_core::policy::{MergedPolicy, SettingState};
use mdm_core::Platform;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub struct MappedDrives;

/// The trays repeat their report every minute.
const FRESH: Duration = Duration::from_secs(150);

/// The trays' latest reports, per caller (`session:<n>`).
static REPORTS: Mutex<BTreeMap<String, (Instant, Vec<DriveReport>)>> = Mutex::new(BTreeMap::new());

/// A tray said how its session's drives are doing.
pub fn report(caller: &str, drives: &[DriveReport]) {
    let mut r = REPORTS.lock().unwrap_or_else(|e| e.into_inner());
    r.retain(|_, (at, _)| at.elapsed() < FRESH);
    if r.len() < 64 || r.contains_key(caller) {
        let drives = drives
            .iter()
            .take(mapped_drives::MAX_DRIVES)
            .cloned()
            .collect();
        r.insert(caller.to_string(), (Instant::now(), drives));
    }
}

fn reports() -> Vec<Vec<DriveReport>> {
    let r = REPORTS.lock().unwrap_or_else(|e| e.into_inner());
    r.values()
        .filter(|(at, _)| at.elapsed() < FRESH)
        .map(|(_, d)| d.clone())
        .collect()
}

/// The drives of the held policy for the tray; `None` where there are none to have (not Windows).
pub fn wanted(m: &MergedPolicy, platform: Platform) -> Option<Vec<MappedDrive>> {
    (platform == Platform::Windows).then(|| {
        mapped_drives::combine(
            m.settings
                .iter()
                .filter(|s| s.setting.setting_type == mapped_drives::SETTING_TYPE)
                .map(|s| &s.setting.value),
        )
    })
}

/// The state for the server, from what the sessions reported about these drives. The detail
/// names letters only: neither people nor addresses.
fn outcome(
    drives: &[MappedDrive],
    sessions: &[Vec<DriveReport>],
) -> (SettingState, Option<String>) {
    if sessions.is_empty() {
        let why = "nobody is signed in, or the MyDM tray isn't running";
        return (SettingState::Compliant, Some(why.into()));
    }
    let letters = |state: DriveState| {
        let found: BTreeSet<&str> = drives
            .iter()
            .filter(|d| {
                sessions
                    .iter()
                    .flatten()
                    .any(|r| r.letter == d.letter && r.state == state)
            })
            .map(|d| d.letter.as_str())
            .collect();
        found.into_iter().collect::<Vec<_>>().join(", ")
    };
    let taken = letters(DriveState::LetterTaken);
    let notes: Vec<String> = [
        (taken.clone(), "the letter is already in use"),
        (
            letters(DriveState::InUse),
            "files on the old address are open",
        ),
        (letters(DriveState::Unreachable), "the share doesn't answer"),
        (
            letters(DriveState::Refused),
            "the server refused the sign-in",
        ),
        (
            letters(DriveState::Disconnected),
            "disconnected by the person",
        ),
    ]
    .into_iter()
    .filter(|(l, _)| !l.is_empty())
    .map(|(l, why)| format!("{l}: {why}"))
    .collect();
    let state = if taken.is_empty() {
        SettingState::Compliant
    } else {
        SettingState::Pending
    };
    (state, (!notes.is_empty()).then(|| notes.join("; ")))
}

impl Plugin for MappedDrives {
    fn name(&self) -> &'static str {
        mapped_drives::TYPE_NAME
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows]
    }
    fn apply(&self, _sys: &dyn Sys, _id: &str, value: &Value, prev: Option<&Value>) -> Applied {
        let drives = match mapped_drives::parse(value) {
            Ok(d) => d,
            Err(e) => return Applied::failed(e, prev.cloned()),
        };
        let (state, detail) = outcome(&drives, &reports());
        let changed = prev != Some(value);
        Applied {
            state: if state == SettingState::Compliant && changed {
                SettingState::Applied
            } else {
                state
            },
            detail,
            record: Some(value.clone()),
        }
    }
    /// The trays disconnect what they connected once the drives are gone from the status, and
    /// signing out ends every such drive anyway: they are never remembered by Windows.
    fn remove(&self, _sys: &dyn Sys, _record: &Value) -> Result<(), String> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::FakeSys;
    use mdm_core::policy::{MergedSetting, Scope, Setting};
    use serde_json::json;

    fn value() -> Value {
        json!({"drives": [
            {"letter": "S", "path": r"\\files\team", "label": "Team"},
            {"letter": "T", "path": r"\\files\tools"}]})
    }

    fn say(l: &str, state: DriveState) -> DriveReport {
        DriveReport {
            letter: l.into(),
            state,
        }
    }

    #[test]
    fn a_share_that_does_not_answer_is_no_failure() {
        let d = mapped_drives::parse(&value()).unwrap();
        let (s, why) = outcome(&d, &[]);
        assert_eq!(s, SettingState::Compliant);
        assert!(why.unwrap().contains("nobody is signed in"));

        let good = vec![
            say("S", DriveState::Connected),
            say("T", DriveState::Connected),
        ];
        assert_eq!(
            outcome(&d, std::slice::from_ref(&good)),
            (SettingState::Compliant, None)
        );

        let bad = vec![
            say("S", DriveState::Unreachable),
            say("T", DriveState::Refused),
        ];
        let (s, why) = outcome(&d, &[good.clone(), bad]);
        assert_eq!(s, SettingState::Compliant);
        assert_eq!(
            why.unwrap(),
            "S: the share doesn't answer; T: the server refused the sign-in"
        );

        // A taken letter is worth an admin's look; one that isn't ours is not mentioned.
        let taken = vec![
            say("S", DriveState::LetterTaken),
            say("X", DriveState::LetterTaken),
        ];
        let (s, why) = outcome(&d, &[good, taken]);
        assert_eq!(s, SettingState::Pending);
        assert_eq!(why.unwrap(), "S: the letter is already in use");
    }

    #[test]
    fn the_service_changes_nothing_itself() {
        let sys = FakeSys::new(Platform::Windows);
        let a = MappedDrives.apply(&sys, "default", &value(), None);
        assert_eq!(a.record, Some(value()));
        assert_ne!(a.state, SettingState::Failed);
        assert!(MappedDrives.remove(&sys, &value()).is_ok());

        let bad = json!({"drives": [{"letter": "C", "path": r"\\files\team"}]});
        let a = MappedDrives.apply(&sys, "default", &bad, Some(&value()));
        assert_eq!(a.state, SettingState::Failed);
        assert_eq!(a.record, Some(value()));
    }

    #[test]
    fn the_tray_gets_the_drives_of_every_setting() {
        let mk = |ty: &str, id: &str, value: Value| MergedSetting {
            setting: Setting {
                setting_type: ty.into(),
                id: id.into(),
                scope: Scope::Device,
                platforms: vec![],
                value,
            },
            policy_id: uuid::Uuid::nil(),
            policy_version: 1,
            priority: 0,
        };
        let other = json!({"drives": [
            {"letter": "S", "path": r"\\other\share"}, {"letter": "U", "path": r"\\other\u"}]});
        let m = MergedPolicy {
            settings: vec![
                mk("windows.mapped_drives@1", "a", value()),
                mk("windows.mapped_drives@1", "b", other.clone()),
                // A major this agent doesn't know is never passed on.
                mk(
                    "windows.mapped_drives@2",
                    "c",
                    json!({"drives": [{"letter": "V", "path": r"\\v\v"}]}),
                ),
            ],
            overridden: vec![],
        };
        let w = wanted(&m, Platform::Windows).unwrap();
        let got: Vec<&str> = w.iter().map(|d| d.path.as_str()).collect();
        assert_eq!(got, [r"\\files\team", r"\\files\tools", r"\\other\u"]);
        assert!(wanted(&m, Platform::Linux).is_none());
    }
}
