// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Staging helper (lab): list the files of one update and check downloaded ones.
//!
//! ```text
//! cargo run --release -p mdm-wsus --example payload -- <wsusscn2.cab> <KB> [title filter]
//!     prints JSON: every non-superseded or superseded bundle with that KB whose title contains the
//!     filter (e.g. "25H2 for x64"), with each payload file's name, URL and catalog digest
//! cargo run --release -p mdm-wsus --example payload -- verify <file> <digest>
//!     exits 0 when the file's SHA-1 matches the catalog digest
//! ```

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("verify") {
        let bytes = std::fs::read(&args[1])?;
        if mdm_wsus::digest_matches(&bytes, &args[2]) {
            println!("ok");
            return Ok(());
        }
        eprintln!("digest mismatch");
        std::process::exit(1);
    }
    let path = args
        .first()
        .ok_or("usage: payload <wsusscn2.cab> <KB> [title filter]")?;
    let kb = args
        .get(1)
        .ok_or("usage: payload <wsusscn2.cab> <KB> [title filter]")?;
    let kb = kb.trim_start_matches("KB");
    let filter = args.get(2).cloned().unwrap_or_default();
    let mut cat = mdm_wsus::Catalog::open(std::io::BufReader::new(std::fs::File::open(path)?))?;
    let pkg = cat.package()?;
    let bundles: Vec<&mdm_wsus::Update> = pkg.updates.iter().filter(|u| u.is_bundle).collect();
    let revs: Vec<u64> = bundles.iter().map(|u| u.revision_id).collect();
    let details = cat.details(&revs, "en")?;
    let mut out = vec![];
    for u in bundles {
        let Some(d) = details.get(&u.revision_id) else {
            continue;
        };
        if d.kb.as_deref() != Some(kb) || !d.title.as_deref().unwrap_or_default().contains(&filter)
        {
            continue;
        }
        let files: Vec<serde_json::Value> = pkg
            .payload(u)
            .into_iter()
            .map(|(digest, url)| {
                let name = url.rsplit('/').next().unwrap_or_default().to_string();
                serde_json::json!({"name": name, "url": url, "sha1_b64": digest})
            })
            .collect();
        out.push(serde_json::json!({
            "kb": kb, "title": d.title, "update_id": u.update_id, "revision": u.revision_number,
            "severity": d.msrc_severity, "superseded": !u.superseded_by.is_empty(), "files": files,
        }));
    }
    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(())
}
