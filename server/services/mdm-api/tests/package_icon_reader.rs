// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The process that reads one package: what it answers, and what its end means.

use mdm_api::package_icons::{read_apart, Effort, Reading, READ_ONE};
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
        let file = std::fs::File::open(fixture(name)).unwrap();
        let here = mdm_pkgicon::pictures_from(file).unwrap();
        assert!(!here.is_empty(), "{name}");
        match read_apart(api, &fixture(name), Effort::USUAL).await {
            Reading::Done(sizes) => assert!(sizes == here, "{name}"),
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
    let text = read_apart(api, &file("text", b"just text"), Effort::USUAL).await;
    assert!(
        matches!(&text, Reading::Done(sizes) if sizes.is_empty()),
        "{text:?}"
    );
    let cut = read_apart(
        api,
        &file("cut.apk", b"PK\x03\x04 and nothing"),
        Effort::USUAL,
    )
    .await;
    assert!(matches!(cut, Reading::Failed(_)), "{cut:?}");
    // Not the package's fault: tried again later.
    let gone = read_apart(api, &dir.join("gone"), Effort::USUAL).await;
    assert!(matches!(gone, Reading::Later(_)), "{gone:?}");
    let none = read_apart(&dir.join("no-program"), &fixture("icon.deb"), Effort::USUAL).await;
    assert!(matches!(none, Reading::Later(_)), "{none:?}");
    // Too little memory to even start: more of it may help, so it isn't given up for good.
    let least = Effort {
        memory: 1 << 20,
        patience: 1,
    };
    let short = read_apart(api, &fixture("icon.apk"), least).await;
    assert!(matches!(short, Reading::Short(_)), "{short:?}");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// It needs nothing of the service's settings, and says nothing but the pictures.
#[test]
fn it_runs_without_settings() {
    let out = std::process::Command::new(API)
        .arg(READ_ONE)
        .arg(fixture("icon.deb"))
        .env_clear()
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(!mdm_pkgicon::unpack(&out.stdout).unwrap().is_empty());
    assert!(out.stderr.is_empty());
}
