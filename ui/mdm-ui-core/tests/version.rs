// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The version of a build that isn't a release (`ui/assets/version.rs`): the date of
//! the server's (`scripts/server-version.sh`) without its hash, and readable wherever versions are compared.

use mdm_core::release::{is_newer, parse_version};
use std::path::Path;

include!("../../assets/version.rs");

#[test]
fn the_apps_version_can_be_compared() {
    let v = mdm_ui_core::about::VERSION;
    assert!(parse_version(v).is_some(), "{v}");
}

#[test]
fn a_build_from_git_has_the_date_of_the_servers_version() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    // No checkout (a source archive), or one whose git folder isn't reachable (a container).
    let Some(version) = mydm_version_from_git(&root) else {
        return;
    };
    let core = parse_version(&version).unwrap_or_else(|| panic!("{version}"));
    // The date alone, exactly as a release of that day would be named.
    assert_eq!(version, format!("{}.{}.{}", core.0, core.1, core.2));
    assert!(core.0 >= 26, "{version}");
    // The next day's release is an update; the same day's and the day before's aren't.
    let on = |d: u64| format!("{}.{}.{d}", core.0, core.1);
    assert!(is_newer(&on(core.2 + 1), &version));
    assert!(!is_newer(&on(core.2), &version));
    assert!(!is_newer(&on(core.2 - 1), &version));
    let script = std::process::Command::new("sh")
        .arg("scripts/server-version.sh")
        .current_dir(&root)
        .env_remove("CI_COMMIT_TAG")
        .env_remove("GITHUB_REF")
        .output();
    // Windows without Git Bash on its PATH has no sh.
    if let Ok(out) = script {
        if out.status.success() {
            let server = String::from_utf8_lossy(&out.stdout).trim().to_string();
            assert_eq!(Some(version.as_str()), server.split('+').next());
            // Side by side, neither is newer than the other.
            assert!(!is_newer(&version, &server) && !is_newer(&server, &version));
        }
    }
}

#[test]
fn an_archive_inside_another_checkout_has_no_version_of_its_own() {
    // This crate's folder stands for an archive unpacked somewhere in a repository.
    let here = Path::new(env!("CARGO_MANIFEST_DIR"));
    assert_eq!(mydm_version_from_git(here), None);
}
