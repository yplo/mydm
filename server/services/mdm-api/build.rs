// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Embed every setting schema from ../../../schema/settings, every policy template from
//! ../../../schema/templates, every application template from ../../../schema/app-templates and
//! every built-in settings sync app definition from ../../../schema/user-sync/apps, so the single server binary validates policies and offers templates without reading files at
//! run time.

use std::{env, fs, path::PathBuf};

fn main() {
    let mut out = embed(
        "settings",
        ".schema.json",
        "/// (`type@major`, schema JSON) for every embedded setting schema.\npub static SETTING_SCHEMAS",
    );
    out += &embed(
        "templates",
        ".json",
        "/// (template id, template JSON) for every embedded policy template.\npub static POLICY_TEMPLATES",
    );
    out += &embed(
        "app-templates",
        ".json",
        "/// (template id, template JSON) for every embedded application template.\npub static APP_TEMPLATES",
    );
    out += &embed(
        "user-sync/apps",
        ".json",
        "/// (app id, definition JSON) for every built-in settings sync app definition.\npub static USER_SYNC_APPS",
    );
    fs::write(
        PathBuf::from(env::var("OUT_DIR").unwrap()).join("schemas.rs"),
        out,
    )
    .unwrap();
}

fn embed(sub: &str, suffix: &str, header: &str) -> String {
    let dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap())
        .join("../../../schema")
        .join(sub);
    println!("cargo:rerun-if-changed={}", dir.display());
    let mut entries: Vec<PathBuf> = fs::read_dir(&dir)
        .unwrap_or_else(|_| panic!("schema/{sub} exists"))
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.to_string_lossy().ends_with(suffix))
        .collect();
    entries.sort();
    let mut out = format!("{header}: &[(&str, &str)] = &[\n");
    for p in entries {
        println!("cargo:rerun-if-changed={}", p.display());
        let name = p
            .file_name()
            .unwrap()
            .to_string_lossy()
            .trim_end_matches(suffix)
            .to_string();
        let abs = fs::canonicalize(&p).unwrap();
        let abs = abs.to_string_lossy().to_string();
        let abs = abs.strip_prefix(r"\\?\").unwrap_or(&abs).replace('\\', "/");
        out += &format!("    ({name:?}, include_str!({abs:?})),\n");
    }
    out += "];\n";
    out
}
