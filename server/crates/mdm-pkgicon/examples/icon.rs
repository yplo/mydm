// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Write the icons of packages into a folder, to look at them:
//! `cargo run -p mdm-pkgicon --example icon -- <out folder> <package>...`

fn main() {
    let mut args = std::env::args().skip(1);
    let out = std::path::PathBuf::from(args.next().expect("an output folder"));
    for p in args {
        let path = std::path::Path::new(&p);
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        let start = std::time::Instant::now();
        let r = mdm_pkgicon::icon(path);
        let took = start.elapsed().as_millis();
        match r {
            Ok(Some(png)) => {
                std::fs::write(out.join(format!("{name}.png")), &png).expect("write");
                println!("{name}: {} bytes, {took} ms", png.len());
            }
            Ok(None) => println!("{name}: no icon, {took} ms"),
            Err(e) => println!("{name}: {e}, {took} ms"),
        }
    }
}
