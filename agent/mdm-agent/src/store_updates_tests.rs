// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Tests of `store_updates.rs`: Windows' history as PowerShell prints it, and what the store lists.

use super::*;
use crate::state::State;
use crate::sys::FakeSys;
use mdm_core::policy::{MergedSetting, Setting};
use serde_json::json;

const MONTHLY: &str = "70ac95c1-9e68-467d-9f66-16b186dfb8b2";
const OTHER: &str = "11111111-aaaa-4bbb-8ccc-000000000001";

fn line(day: &str, result: &str, client: &str, class: &str, title: &str) -> String {
    format!("2026-12-{day}T03:04:05Z\t1\t{result}\t{client}\t{class}\t{title}")
}

fn past(lines: &[String]) -> Vec<Past> {
    let sys = FakeSys::new(Platform::Windows);
    sys.answer("powershell.exe", 0, &lines.join("\r\n"));
    read(&sys).unwrap()
}

fn history() -> Vec<Past> {
    let ok = format!("2\t0\t{MONTHLY}");
    let security = format!("{},cd5ffd1e-e932-4e3a-bf74-18f0b1bc5d0d", SECURITY[0]);
    past(&[
        line("20", &ok, "Moupdate", DEFINITIONS, "Security Intelligence Update for Microsoft Defender Antivirus - KB2267602 (Version 1.443.12.0)"),
        line("19", &ok, "Moupdate", DEFINITIONS, "Security Intelligence Update for Microsoft Defender Antivirus - KB2267602 (Version 1.443.9.0)"),
        line("10", &ok, "MyDM Agent", &security, "2026-12 Kumulatives Update für Windows 11 (KB5072033) (26100.7462)"),
        line("09", &format!("4\t-2147023293\t{MONTHLY}"), "UpdateOrchestrator", &security, "2026-12 Kumulatives Update für Windows 11 (KB5072033) (26100.7462)"),
        line("08", &format!("4\t-2147023293\t{MONTHLY}"), "UpdateOrchestrator", "", "2026-12 Cumulative Update for .NET Framework 3.5 and 4.8.1 (KB5066128)"),
        line("07", &ok, "UpdateOrchestrator", DRIVERS, "Broadcom Inc. - Display - 9.17.11.4"),
        line("07", &ok, "MyDM Agent", DRIVERS, "Broadcom Inc. - Net - 1.9.21.0"),
        line("06", &format!("1\t0\t{MONTHLY}"), "UpdateOrchestrator", "", "Still running (KB5000001)"),
        "not a line".into(),
    ])
}

fn policy(install: Value) -> MergedPolicy {
    let setting: Setting = serde_json::from_value(
        json!({"type": "windows.updates@1", "id": "default", "value": {"install": install}}),
    )
    .unwrap();
    MergedPolicy {
        settings: vec![MergedSetting {
            setting,
            policy_id: uuid::Uuid::nil(),
            policy_version: 1,
            priority: 0,
        }],
        overridden: vec![],
    }
}

fn now() -> DateTime<Utc> {
    "2026-12-26T12:00:00Z".parse().unwrap()
}

#[test]
fn windows_history_is_read() {
    let all: Vec<String> = history()
        .iter()
        .map(|p| format!("{:?} {} {} {}", p.did, p.id, p.icon, p.name))
        .collect();
    let name = "2026-12 Kumulatives Update für Windows 11 (26100.7462)";
    assert_eq!(all.len(), 6, "{all:#?}");
    assert!(all[0].starts_with("Installed update:kb2267602 antivirus Security Intelligence"));
    assert_eq!(
        all[2],
        format!("Installed update:kb5072033 security_update {name}")
    );
    assert_eq!(
        all[4],
        "Failed update:kb5066128 development 2026-12 Cumulative Update for .NET Framework 3.5 and 4.8.1"
    );
    assert!(all[5].contains(" graphics_card Broadcom"), "{}", all[5]);
    let failed = &history()[3];
    assert_eq!(
        failed.detail.as_deref(),
        Some("Windows Update error 0x80070643")
    );
    assert!(history()[2].ours && !failed.ours);
}

/// Lines of a real Windows 11 25H2 PC: it leaves the categories empty.
#[test]
fn titles_tell_what_windows_11_leaves_out() {
    let ok = format!("2\t0\t{MONTHLY}");
    let all: Vec<String> = past(&[
        line("25", &ok, "Windows Defender", "", "Security Intelligence Update for Microsoft Defender Antivirus - KB2267602 (Version 1.467.173.0) - Current Channel (Broad)"),
        line("22", &ok, "MoUpdateOrchestrator", "", "2026-12 Security Update (KB5143579) (26200.10251)"),
        line("19", &ok, "MoUpdateOrchestrator", "", "Update for Microsoft Defender Antivirus antimalware platform - KB4052623 (Version 4.18.26110.10) - Current Channel (Broad)"),
        line("16", &ok, "MoUpdateOrchestrator", ",,,,", "Windows Malicious Software Removal Tool x64 - v5.148 (KB890830)"),
        line("08", &ok, "Device Driver Retrieval Client", "", "Realtek Audio Driver Update (6.0.9.1)"),
        line("07", &ok, "UpdateOrchestrator", "", "Broadcom Inc. - Display - 9.17.11.4"),
        // MyDM's own driver updates are in the store as drivers.
        line("06", &ok, "MyDM Agent", "", "Broadcom Inc. - Net - 1.9.21.0"),
    ])
    .iter()
    .map(|p| format!("{} {} {}", p.icon, p.name, p.definitions))
    .collect();
    assert_eq!(
        all,
        [
            "antivirus Security Intelligence Update for Microsoft Defender Antivirus true",
            "security_update 2026-12 Security Update (26200.10251) false",
            "antivirus Update for Microsoft Defender Antivirus antimalware platform false",
            "antivirus Windows Malicious Software Removal Tool x64 - v5.148 false",
            "sound Realtek Audio Driver Update (6.0.9.1) false",
            "graphics_card Broadcom Inc. - Display - 9.17.11.4 false",
        ]
    );
}

#[test]
fn the_newest_line_of_an_update_counts() {
    let st = State::default_for_tests();
    let l = listed(&st, &policy(json!([])), &history(), &BTreeSet::new(), now());
    let l: Vec<_> = l
        .iter()
        .map(|(a, _)| (a.id.as_str(), a.state, a.version.as_deref()))
        .collect();
    assert_eq!(
        l[..3],
        [
            ("update:kb5066128", StoreState::Failed, Some("KB5066128")),
            ("update:kb2267602", StoreState::Installed, Some("KB2267602")),
            ("update:kb5072033", StoreState::Installed, Some("KB5072033")),
        ]
    );
    assert_eq!((l.len(), l[3].1, l[3].2), (4, StoreState::Installed, None));
    // A month later nobody has to hear of the one that failed.
    let later = now() + chrono::Duration::days(30);
    let l = listed(&st, &policy(json!([])), &history(), &BTreeSet::new(), later);
    assert!(l.iter().all(|(a, _)| a.state == StoreState::Installed));
}

#[test]
fn approved_updates_wait_install_and_fail() {
    let m = policy(json!([
        {"update_id": MONTHLY.to_uppercase(), "kb": "5072033", "title": "2026-12 Cumulative Update for Windows 11 (KB5072033)", "files": []},
        {"update_id": OTHER, "kb": "5000002", "title": "For another Windows", "files": []},
    ]));
    let mut st = State::default_for_tests();
    let key = "windows.updates#default".to_string();
    let first = |st: &State, busy: &BTreeSet<String>| {
        let mut l = listed(st, &m, &history(), busy, now());
        let twice = l.iter().filter(|(a, _)| a.id == "update:kb5072033").count();
        assert_eq!(twice, 1, "not again from Windows' history");
        assert!(l.iter().all(|(a, _)| a.name != "For another Windows"));
        // The approved one is the first: those that need something come before the installed.
        let at = l.iter().position(|(a, _)| a.id == "update:kb5072033");
        l.remove(if st.applied.is_empty() {
            0
        } else {
            at.unwrap()
        })
    };
    // Before the first scan only Windows' own history.
    assert_eq!(first(&st, &BTreeSet::new()).0.id, "update:kb5066128");
    let missing = json!([{"id": MONTHLY, "kb": "5072033", "title": "x", "security": true}]);
    st.applied.insert(
        key.clone(),
        json!({"missing": missing, "installed": [], "scanned_at": "2026-12-26T11:00:00Z"}),
    );
    let (a, icon) = first(&st, &BTreeSet::new());
    assert_eq!(a.name, "2026-12 Cumulative Update for Windows 11");
    assert_eq!((a.state, icon), (StoreState::Available, "security_update"));
    assert!(a.required && a.has_icon && a.kind.as_deref() == Some(KIND));
    assert!(!changed(&st.applied, now() - chrono::Duration::hours(2)));
    let busy = BTreeSet::from([MONTHLY.to_string()]);
    assert_eq!(first(&st, &busy).0.state, StoreState::Installing);
    let tried = |result: i64| json!([{"id": MONTHLY, "result": result, "hresult": -2147023293}]);
    st.applied.get_mut(&key).unwrap()["installed"] = tried(4);
    let a = first(&st, &BTreeSet::new()).0;
    assert_eq!(a.state, StoreState::Failed);
    assert_eq!(a.detail.as_deref(), Some("Windows Update error 0x80070643"));
    st.applied.get_mut(&key).unwrap()["installed"] = tried(2);
    assert_eq!(first(&st, &BTreeSet::new()).0.state, StoreState::Installed);
    assert!(changed(&st.applied, now() - chrono::Duration::hours(2)));
    assert!(!changed(&st.applied, now()));
}
