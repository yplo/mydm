// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! List the setting types of ../../../schema/settings (`type@major` from each file name) for the
//! discovery document's `setting_types` (docs/contracts/v1.md §8). Only the names: the schemas
//! themselves are validated by `mdm-api`.

use std::{env, fs, path::PathBuf};

fn main() {
    let dir =
        PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap()).join("../../../schema/settings");
    println!("cargo:rerun-if-changed={}", dir.display());
    let mut names: Vec<String> = fs::read_dir(&dir)
        .expect("schema/settings exists")
        .filter_map(|e| e.ok())
        .filter_map(|e| {
            e.file_name()
                .to_string_lossy()
                .strip_suffix(".schema.json")
                .map(String::from)
        })
        .collect();
    names.sort();
    let mut out = String::from(
        "/// `type@major` of every setting schema, sorted.\npub static SETTING_TYPES: &[&str] = &[\n",
    );
    for n in names {
        out += &format!("    {n:?},\n");
    }
    out += "];\n";
    fs::write(
        PathBuf::from(env::var("OUT_DIR").unwrap()).join("setting_types.rs"),
        out,
    )
    .unwrap();
}
