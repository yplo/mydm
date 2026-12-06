// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Every setting schema in schema/settings/ is valid JSON, named
//! `<type>@<major>.schema.json`, with a matching `$id` and an `x-amapi` block
//! (AGENTS.md: each Android schema declares its AMAPI field or none).

use std::path::PathBuf;

#[test]
fn setting_schemas_are_well_formed() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../schema/settings");
    let mut n = 0;
    for entry in std::fs::read_dir(&dir).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().to_string();
        let ty = name
            .strip_suffix(".schema.json")
            .unwrap_or_else(|| panic!("{name}: bad file name"));
        let (base, major) = mdm_core::policy::split_type(ty);
        assert!(major.is_some(), "{name}: missing @major");
        assert!(
            base.starts_with("android.")
                || base.starts_with("mdm.")
                || base.starts_with("windows.")
                || base.starts_with("linux.")
                || base.starts_with("desktop.")
                || base.starts_with("freebsd."),
            "{name}: unknown namespace"
        );
        let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap())
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(v["$id"], format!("mdm:setting/{ty}"), "{name}: $id");
        assert_eq!(v["type"], "object", "{name}: value must be an object");
        if base.starts_with("android.") || base.starts_with("mdm.") {
            assert!(
                v.get("x-amapi").is_some_and(|a| a.get("field").is_some()),
                "{name}: x-amapi.field missing"
            );
        }
        n += 1;
    }
    assert!(n >= 11);
}
