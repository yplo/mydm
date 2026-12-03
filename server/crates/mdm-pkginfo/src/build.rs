// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Small but valid packages for tests and lab tools: a `.deb` with only its control file, an
//! `.rpm` with only its lead and headers, and an MSI with only its Property table and summary
//! information. `inspect` reads them like real ones.

use std::io::{Cursor, Write};

/// A `.deb` whose control file names `package`, `version` and `arch` (Debian names: `amd64`).
pub fn deb(package: &str, version: &str, arch: &str) -> Vec<u8> {
    let control = format!(
        "Package: {package}\nVersion: {version}\nArchitecture: {arch}\nMaintainer: MyDM tests\n"
    );
    let mut tar = tar::Builder::new(Vec::new());
    let mut h = tar::Header::new_gnu();
    h.set_size(control.len() as u64);
    h.set_mode(0o644);
    h.set_cksum();
    tar.append_data(&mut h, "./control", control.as_bytes())
        .expect("tar in memory");
    let tar = tar.into_inner().expect("tar in memory");
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    gz.write_all(&tar).expect("gzip in memory");
    let gz = gz.finish().expect("gzip in memory");
    let mut out = b"!<arch>\n".to_vec();
    for (name, data) in [
        ("debian-binary", &b"2.0\n"[..]),
        ("control.tar.gz", &gz[..]),
    ] {
        out.extend(
            format!(
                "{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
                name,
                0,
                0,
                0,
                100644,
                data.len()
            )
            .as_bytes(),
        );
        out.extend(data);
        if data.len() % 2 == 1 {
            out.push(b'\n');
        }
    }
    out
}

/// An `.rpm` with a lead, an empty signature header and a header naming `name`, `version`,
/// `release` and `arch` (RPM names: `x86_64`, `noarch`); no payload.
pub fn rpm(name: &str, version: &str, release: &str, arch: &str) -> Vec<u8> {
    fn header(entries: &[(u32, &str)]) -> Vec<u8> {
        let mut index = Vec::new();
        let mut store = Vec::new();
        for (tag, value) in entries {
            index.extend(tag.to_be_bytes());
            index.extend(6u32.to_be_bytes()); // STRING
            index.extend((store.len() as u32).to_be_bytes());
            index.extend(1u32.to_be_bytes());
            store.extend(value.as_bytes());
            store.push(0);
        }
        let mut out = vec![0x8E, 0xAD, 0xE8, 0x01, 0, 0, 0, 0];
        out.extend((entries.len() as u32).to_be_bytes());
        out.extend((store.len() as u32).to_be_bytes());
        out.extend(index);
        out.extend(store);
        out
    }
    let mut lead = vec![0xED, 0xAB, 0xEE, 0xDB, 3, 0, 0, 0, 0, 1];
    let mut n = name.as_bytes().to_vec();
    n.resize(66, 0);
    lead.extend(n);
    lead.extend([0, 1, 0, 5]); // os, signature type 5
    lead.resize(96, 0);
    let mut out = lead;
    out.extend(header(&[]));
    while out.len() % 8 != 0 {
        out.push(0);
    }
    out.extend(header(&[
        (1000, name),
        (1001, version),
        (1002, release),
        (1011, "MyDM tests"),
        (1022, arch),
    ]));
    out
}

/// An MSI with ProductName, ProductVersion, ProductCode, UpgradeCode and ALLUSERS=1, built for
/// `arch` (summary information Template platform: `x64`, `Arm64`, `Intel`).
pub fn msi(product: &str, version: &str, arch: &str) -> Vec<u8> {
    use msi::{Column, Insert, Package, PackageType, Value};
    let mut pkg =
        Package::create(PackageType::Installer, Cursor::new(Vec::new())).expect("msi in memory");
    pkg.summary_info_mut().set_arch(arch);
    pkg.create_table(
        "Property",
        vec![
            Column::build("Property").primary_key().id_string(72),
            Column::build("Value").nullable().formatted_string(0),
        ],
    )
    .expect("Property table");
    let rows = [
        ("ProductName", product),
        ("ProductVersion", version),
        ("ProductCode", "{6A1B2C3D-0000-4000-8000-000000000001}"),
        ("UpgradeCode", "{6A1B2C3D-0000-4000-8000-000000000002}"),
        ("Manufacturer", "MyDM tests"),
        ("ALLUSERS", "1"),
    ]
    .iter()
    .map(|(k, v)| vec![Value::from(*k), Value::from(*v)])
    .collect();
    pkg.insert_rows(Insert::into("Property").rows(rows))
        .expect("Property rows");
    pkg.into_inner().expect("msi in memory").into_inner()
}

#[cfg(test)]
mod tests {
    #[test]
    fn built_packages_read_back() {
        let d = crate::inspect(&super::deb("mdm-agent", "0.4.0", "arm64")).unwrap();
        assert_eq!(
            (
                d.format,
                d.package_name.as_deref(),
                d.version.as_deref(),
                d.architecture.as_deref()
            ),
            ("deb", Some("mdm-agent"), Some("0.4.0"), Some("arm64"))
        );
        let m = crate::inspect(&super::msi("MyDM Agent", "0.4.0", "x64")).unwrap();
        assert_eq!(
            (
                m.format,
                m.name.as_deref(),
                m.version.as_deref(),
                m.architecture.as_deref()
            ),
            ("msi", Some("MyDM Agent"), Some("0.4.0"), Some("x64"))
        );
        assert_eq!(m.install_scope, Some("machine"));
    }
}
