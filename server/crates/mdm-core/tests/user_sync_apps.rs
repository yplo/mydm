// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Every built-in settings sync app definition (`schema/user-sync/apps/*.json`) parses, is named
//! after its id and passes the same guard rails as an admin's upload
//! (docs/design/user-settings-sync.md, "Adding apps").

use mdm_core::user_sync::app_def::{check, AppDef};
use std::path::PathBuf;

#[test]
fn built_in_definitions_pass_the_guard_rails() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../schema/user-sync/apps");
    let mut n = 0;
    for e in std::fs::read_dir(&dir).unwrap() {
        let p = e.unwrap().path();
        if p.extension().and_then(|x| x.to_str()) != Some("json") {
            continue;
        }
        let d: AppDef = serde_json::from_slice(&std::fs::read(&p).unwrap())
            .unwrap_or_else(|e| panic!("{}: {e}", p.display()));
        assert_eq!(
            p.file_stem().unwrap().to_str().unwrap(),
            d.id,
            "{}: the file is named after the id",
            p.display()
        );
        check(&d).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
        n += 1;
    }
    assert!(n >= 10, "only {n} definitions");
}
