// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! List a directory of an ISO (ISO 9660 or UDF), or print where a file is: `isols <iso> [path]`.
fn main() {
    let a: Vec<String> = std::env::args().collect();
    let mut m = mdm_netboot::media::Media::open(std::path::Path::new(&a[1])).expect("open");
    let path = a.get(2).map(String::as_str).unwrap_or("");
    println!("({})", m.kind());
    if let Some(list) = m.list(path).expect("read") {
        for (name, dir, size) in list {
            println!("{name}{}  {size}", if dir { "/" } else { "" });
        }
    } else if let Some(f) = m.file(path).expect("read") {
        println!(
            "{path}: {} bytes in {} extent(s), first at {:?}",
            f.size,
            f.extents.len(),
            f.extents.first()
        );
    } else {
        println!("{path}: not found");
    }
}
