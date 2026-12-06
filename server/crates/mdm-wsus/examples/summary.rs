// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Summarise a wsusscn2.cab: `cargo run --release -p mdm-wsus --example summary -- <wsusscn2.cab> [KB]`
//! Prints the catalog date, update counts and the newest non-superseded security bundles for
//! Windows 11 (titles from the localized files), or the details of one KB.

use std::time::Instant;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::args()
        .nth(1)
        .ok_or("usage: summary <wsusscn2.cab> [KB]")?;
    let kb = std::env::args().nth(2);
    let t = Instant::now();
    let mut cat = mdm_wsus::Catalog::open(std::io::BufReader::new(std::fs::File::open(&path)?))?;
    let pkg = cat.package()?;
    println!(
        "catalog {} ({} cabinets): {} updates, {} file locations, read in {:.1?}",
        pkg.creation_date.as_deref().unwrap_or("?"),
        cat.index.len(),
        pkg.updates.len(),
        pkg.file_locations.len(),
        t.elapsed()
    );
    let current: Vec<&mdm_wsus::Update> = pkg.current().collect();
    let bundles: Vec<&mdm_wsus::Update> = current
        .iter()
        .copied()
        .filter(|u| u.is_bundle && u.classification.as_deref() == Some(mdm_wsus::SECURITY_UPDATES))
        .collect();
    println!(
        "{} not superseded, {} of them security bundles",
        current.len(),
        bundles.len()
    );
    let revs: Vec<u64> = bundles.iter().map(|u| u.revision_id).collect();
    let details = cat.details(&revs, "en")?;
    let mut rows: Vec<(&mdm_wsus::Update, &mdm_wsus::Details)> = bundles
        .iter()
        .filter_map(|u| details.get(&u.revision_id).map(|d| (*u, d)))
        .filter(|(_, d)| match &kb {
            Some(k) => d.kb.as_deref() == Some(k.trim_start_matches("KB")),
            None => d
                .title
                .as_deref()
                .is_some_and(|t| t.contains("Windows 11") && t.contains("Cumulative")),
        })
        .collect();
    rows.sort_by(|a, b| b.0.creation_date.cmp(&a.0.creation_date));
    for (u, d) in rows.iter().take(8) {
        println!(
            "KB{:<8} {:<9} {}  [{} file(s)]",
            d.kb.as_deref().unwrap_or("?"),
            d.msrc_severity.as_deref().unwrap_or("-"),
            d.title.as_deref().unwrap_or("?"),
            pkg.urls(u).len()
        );
        if kb.is_some() {
            for url in pkg.urls(u) {
                println!("    {url}");
            }
        }
    }
    println!("done in {:.1?}", t.elapsed());
    Ok(())
}
