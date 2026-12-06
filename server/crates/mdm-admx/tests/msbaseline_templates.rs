// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The Microsoft security baseline templates (schema/templates/ms-baseline-*.json) are what the
//! generator makes from their data files (schema/templates/msbaseline/*.json): run
//! `cargo run -p mdm-admx --example msbaseline -- build` after changing either.

#[allow(dead_code)]
#[path = "../examples/msbaseline.rs"]
mod tool;

#[test]
fn templates_match_their_data_files() {
    if let Err(e) = tool::build(true) {
        panic!("{e}");
    }
}
