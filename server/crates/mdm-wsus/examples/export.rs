// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Export what a WSUS server needs to offer one update to Windows Update:
//! `cargo run --release -p mdm-wsus --example export -- <wsusscn2.cab> <update id> [lang] > out.json`
//!
//! The update, its bundled children and every prerequisite down to the root detectoids, each
//! with its catalog revision, flags, prerequisite update IDs, payload files (SHA-1 digest and
//! Microsoft URL) and its core, extended and localized metadata fragments unchanged. Used by
//! the phase 14 spike (`server/deploy/lab-wsus-spike.py`); the Rust endpoint will do the same
//! from the stored catalog.

use std::collections::{BTreeMap, BTreeSet};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let path = args
        .next()
        .ok_or("usage: export <wsusscn2.cab> <update id> [lang]")?;
    let target = args
        .next()
        .ok_or("usage: export <wsusscn2.cab> <update id> [lang]")?
        .to_lowercase();
    let lang = args.next().unwrap_or_else(|| "en".into());
    let mut cat = mdm_wsus::Catalog::open(std::io::BufReader::new(std::fs::File::open(&path)?))?;
    let pkg = cat.package()?;
    // Newest revision of each update ID.
    let mut by_id: BTreeMap<String, &mdm_wsus::Update> = BTreeMap::new();
    for u in &pkg.updates {
        let e = by_id.entry(u.update_id.to_lowercase()).or_insert(u);
        if u.revision_number > e.revision_number {
            *e = u;
        }
    }
    let start = *by_id.get(&target).ok_or("update id not in the catalog")?;
    let mut want: BTreeSet<u64> = BTreeSet::new();
    let mut todo = vec![start];
    for child in pkg
        .updates
        .iter()
        .filter(|c| c.bundled_by.contains(&start.revision_id))
    {
        todo.push(child);
    }
    let mut missing = BTreeSet::new();
    while let Some(u) = todo.pop() {
        if !want.insert(u.revision_id) {
            continue;
        }
        for p in &u.prerequisites {
            match by_id.get(&p.to_lowercase()) {
                Some(q) => todo.push(q),
                None => {
                    missing.insert(p.clone());
                }
            }
        }
    }
    let revs: Vec<u64> = want.iter().copied().collect();
    let frags = cat.fragments(&revs, &lang)?;
    let by_rev = pkg.by_revision();
    let text = |b: &Option<Vec<u8>>| b.as_ref().map(|v| String::from_utf8_lossy(v).into_owned());
    let mut out = vec![];
    for r in &revs {
        let u = by_rev[r];
        let f = frags.get(r).cloned().unwrap_or_default();
        let files: Vec<serde_json::Value> = u
            .files
            .iter()
            .map(|d| serde_json::json!({"digest": d, "url": pkg.file_locations.get(d)}))
            .collect();
        out.push(serde_json::json!({
            "update_id": u.update_id,
            "revision_number": u.revision_number,
            "revision_id": u.revision_id,
            "is_leaf": u.is_leaf,
            "is_bundle": u.is_bundle,
            "deployment_action": u.deployment_action,
            "prerequisites": u.prerequisites,
            "bundled_by": u.bundled_by,
            "files": files,
            "core": text(&f.core),
            "extended": text(&f.extended),
            "localized": text(&f.localized),
        }));
    }
    eprintln!(
        "{} revisions ({} prerequisite IDs not in the catalog: {:?})",
        out.len(),
        missing.len(),
        missing
    );
    println!(
        "{}",
        serde_json::to_string_pretty(
            &serde_json::json!({"target": start.revision_id, "updates": out})
        )?
    );
    Ok(())
}
