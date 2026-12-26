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
        let r = std::fs::File::open(path)
            .map_err(mdm_pkgicon::Error::from)
            .and_then(mdm_pkgicon::pictures_from);
        let took = start.elapsed().as_millis();
        match r {
            Ok(sizes) if sizes.is_empty() => println!("{name}: no icon, {took} ms"),
            Ok(sizes) => {
                for s in &sizes {
                    let file = out.join(format!("{name}.{}.png", s.px));
                    std::fs::write(file, &s.png).expect("write");
                }
                let sizes: Vec<String> = sizes.iter().map(|s| s.px.to_string()).collect();
                println!("{name}: {} pixels, {took} ms", sizes.join(", "));
            }
            Err(e) => println!("{name}: {e}, {took} ms"),
        }
    }
}
