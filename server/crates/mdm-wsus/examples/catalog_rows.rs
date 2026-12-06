// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! What a catalog import would store: `cargo run --release -p mdm-wsus --example catalog_rows -- <wsusscn2.cab> [KB]`
//! Prints the number of updates, how many are current, the classifications, and one KB's row.

use std::collections::BTreeMap;
use std::time::Instant;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::args()
        .nth(1)
        .ok_or("usage: catalog_rows <wsusscn2.cab> [KB]")?;
    let kb = std::env::args().nth(2);
    let t = Instant::now();
    let mut cat = mdm_wsus::Catalog::open(std::io::BufReader::new(std::fs::File::open(&path)?))?;
    let pkg = cat.package()?;
    let need = mdm_wsus::import::needed_revisions(&pkg);
    let details = cat.details(&need, "en")?;
    let rows = mdm_wsus::import::rows(&pkg, &details);
    let current = rows.iter().filter(|r| r.superseded_by.is_empty()).count();
    let files: usize = rows.iter().map(|r| r.files.len()).sum();
    println!(
        "{} updates ({} current), {} files, read in {:.1?}",
        rows.len(),
        current,
        files,
        t.elapsed()
    );
    let mut classes: BTreeMap<String, usize> = BTreeMap::new();
    for r in &rows {
        *classes
            .entry(r.classification_name.clone().unwrap_or_default())
            .or_default() += 1;
    }
    for (c, n) in classes {
        println!("  {n:6}  {c}");
    }
    if let Some(kb) = kb {
        for r in rows
            .iter()
            .filter(|r| r.kb.as_deref() == Some(kb.trim_start_matches("KB")))
        {
            println!("{}", serde_json::to_string_pretty(r)?);
        }
    }
    Ok(())
}
