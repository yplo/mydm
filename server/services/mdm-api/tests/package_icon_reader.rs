// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The process that reads one package: what it answers, and what its end means.

use mdm_api::package_icons::{read_apart, Reading, READ_ONE};
use std::path::{Path, PathBuf};

const API: &str = env!("CARGO_BIN_EXE_mdm-api");

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../crates/mdm-pkgicon/tests/fixtures")
        .join(name)
}

#[tokio::test]
async fn a_package_is_read_by_a_process_of_its_own() {
    let api = Path::new(API);
    for name in ["icon.apk", "icon.deb", "icon.rpm", "icon.exe"] {
        let here = mdm_pkgicon::icon(&fixture(name)).unwrap();
        match read_apart(api, &fixture(name)).await {
            Reading::Done(png) => assert_eq!(png, here, "{name}"),
            other => panic!("{name}: {other:?}"),
        }
    }
    let dir = std::env::temp_dir().join(format!("mydm-reader-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = |name: &str, b: &[u8]| {
        let p = dir.join(name);
        std::fs::write(&p, b).unwrap();
        p
    };
    let text = read_apart(api, &file("text", b"just text")).await;
    assert!(matches!(text, Reading::Done(None)), "{text:?}");
    let cut = read_apart(api, &file("cut.apk", b"PK\x03\x04 and nothing")).await;
    assert!(matches!(cut, Reading::Failed(_)), "{cut:?}");
    // Not the package's fault: tried again later.
    let gone = read_apart(api, &dir.join("gone")).await;
    assert!(matches!(gone, Reading::Later(_)), "{gone:?}");
    let none = read_apart(&dir.join("no-program"), &fixture("icon.deb")).await;
    assert!(matches!(none, Reading::Later(_)), "{none:?}");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// It needs nothing of the service's settings, and says nothing but the picture.
#[test]
fn it_runs_without_settings() {
    let out = std::process::Command::new(API)
        .arg(READ_ONE)
        .arg(fixture("icon.deb"))
        .env_clear()
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(out.stdout.starts_with(b"\x89PNG"));
    assert!(out.stderr.is_empty());
}
