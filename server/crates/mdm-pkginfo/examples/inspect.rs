// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Print what an upload would read from a package: `cargo run -p mdm-pkginfo --example inspect -- <file>…`
fn main() {
    for path in std::env::args().skip(1) {
        match std::fs::read(&path).map(|b| mdm_pkginfo::inspect(&b)) {
            Ok(Ok(info)) => println!("{path}: {info:#?}"),
            Ok(Err(e)) => println!("{path}: {e}"),
            Err(e) => println!("{path}: {e}"),
        }
    }
}
