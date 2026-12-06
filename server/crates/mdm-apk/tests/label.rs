// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The app's display name from real APKs.

use std::path::PathBuf;

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../mdm-feeds/tests/fixtures/fdroid")
        .join(name)
}

#[test]
fn literal_label_from_the_manifest() {
    let f = std::fs::File::open(fixture("org.example.hello_3.apk")).unwrap();
    let info = mdm_apk::parse(std::io::BufReader::new(f)).unwrap();
    assert_eq!(info.package_name, "org.example.hello");
    assert_eq!(info.label.as_deref(), Some("Hello"));
}

/// `MDM_APK=<path> MDM_APK_LABEL=<expected> cargo test -p mdm-apk --test label -- --ignored`:
/// a label that is a string resource, resolved through resources.arsc.
#[test]
#[ignore]
fn label_of_a_given_apk() {
    let path = std::env::var("MDM_APK").expect("MDM_APK");
    let info = mdm_apk::parse(std::io::BufReader::new(std::fs::File::open(path).unwrap())).unwrap();
    println!("{} -> {:?}", info.package_name, info.label);
    if let Ok(want) = std::env::var("MDM_APK_LABEL") {
        assert_eq!(info.label.as_deref(), Some(want.as_str()));
    }
}
