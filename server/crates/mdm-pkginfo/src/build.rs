// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Small but valid packages for tests and lab tools: a `.deb` with only its control file, an
//! `.rpm` with only its lead and headers, and an MSI with only its Property table and summary
//! information, and signed MSIX packages and bundles with only their manifest. `inspect` reads them
//! like real ones.

use std::io::{Cursor, Write};

/// A `.tar.gz` with these files: also one member of an Alpine package or index.
pub fn tar_gz(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut tar = tar::Builder::new(Vec::new());
    for (name, data) in files {
        let mut h = tar::Header::new_gnu();
        h.set_size(data.len() as u64);
        h.set_mode(0o644);
        h.set_cksum();
        tar.append_data(&mut h, name, *data).expect("tar in memory");
    }
    let tar = tar.into_inner().expect("tar in memory");
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    gz.write_all(&tar).expect("gzip in memory");
    gz.finish().expect("gzip in memory")
}

/// A `.deb` whose control file names `package`, `version` and `arch` (Debian names: `amd64`).
pub fn deb(package: &str, version: &str, arch: &str) -> Vec<u8> {
    let control = format!(
        "Package: {package}\nVersion: {version}\nArchitecture: {arch}\nMaintainer: MyDM tests\n"
    );
    let gz = tar_gz(&[("./control", control.as_bytes())]);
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

/// What a made-up MSIX package says about itself.
#[derive(Debug, Clone, Copy)]
pub struct App<'a> {
    pub name: &'a str,
    /// Must be the subject of the signer's certificate.
    pub publisher: &'a str,
    pub version: &'a str,
    /// `x64`, `x86`, `arm64` or `neutral`
    pub arch: &'a str,
    pub display_name: &'a str,
    /// Framework packages of the same publisher: name and oldest version.
    pub needs: &'a [(&'a str, &'a str)],
    pub framework: bool,
}

/// A zip file with these files, uncompressed.
pub fn zip(files: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut z = ::zip::ZipWriter::new(Cursor::new(Vec::new()));
    let stored = ::zip::write::SimpleFileOptions::default()
        .compression_method(::zip::CompressionMethod::Stored);
    for (name, data) in files {
        z.start_file(name.as_str(), stored).expect("zip in memory");
        z.write_all(data).expect("zip in memory");
    }
    z.finish().expect("zip in memory").into_inner()
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('"', "&quot;")
}

/// The block map over one file, and the signature over the block map.
fn seal(file: &str, data: &[u8], signer: &mdm_codesign::Signer) -> [(String, Vec<u8>); 2] {
    use base64::Engine;
    use sha2::{Digest, Sha256};
    let blocks: String = data
        .chunks(64 * 1024)
        .map(|b| {
            let hash = base64::engine::general_purpose::STANDARD.encode(Sha256::digest(b));
            format!("<Block Hash=\"{hash}\"/>")
        })
        .collect();
    let map = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><BlockMap xmlns=\"http://schemas.microsoft.com/appx/2010/blockmap\" HashMethod=\"http://www.w3.org/2001/04/xmlenc#sha256\"><File Name=\"{}\" Size=\"{}\" LfhSize=\"46\">{blocks}</File></BlockMap>",
        file.replace('/', "\\"),
        data.len()
    );
    let hash: [u8; 32] = Sha256::digest(map.as_bytes()).into();
    let signature = mdm_codesign::testing::appx_signature(signer, &hash);
    [
        (crate::msix::BLOCK_MAP.to_string(), map.into_bytes()),
        (crate::msix::SIGNATURE.to_string(), signature),
    ]
}

/// The files of a signed MSIX package without any program in it.
pub fn msix_parts(a: &App, signer: &mdm_codesign::Signer) -> Vec<(String, Vec<u8>)> {
    let publisher = escape(a.publisher);
    let needs: String = a
        .needs
        .iter()
        .map(|(n, v)| {
            format!(
                "<PackageDependency Name=\"{n}\" MinVersion=\"{v}\" Publisher=\"{publisher}\"/>"
            )
        })
        .collect();
    let framework = if a.framework {
        "<Framework>true</Framework>"
    } else {
        ""
    };
    let manifest = format!(
        "\u{feff}<?xml version=\"1.0\" encoding=\"utf-8\"?><Package xmlns=\"http://schemas.microsoft.com/appx/manifest/foundation/windows10\"><Identity Name=\"{}\" Publisher=\"{publisher}\" Version=\"{}\" ProcessorArchitecture=\"{}\"/><Properties>{framework}<DisplayName>{}</DisplayName><PublisherDisplayName>Contoso</PublisherDisplayName></Properties><Dependencies><TargetDeviceFamily Name=\"Windows.Desktop\" MinVersion=\"10.0.17763.0\" MaxVersionTested=\"10.0.22621.0\"/>{needs}</Dependencies></Package>",
        a.name,
        a.version,
        a.arch,
        escape(a.display_name),
    )
    .into_bytes();
    let mut out = vec![(crate::msix::MANIFEST.to_string(), manifest)];
    let sealed = seal(crate::msix::MANIFEST, &out[0].1, signer);
    out.extend(sealed);
    out
}

/// A signed MSIX package that [`crate::inspect`] reads. Windows wouldn't install it: it has no
/// content types and no program.
pub fn msix(a: &App, signer: &mdm_codesign::Signer) -> Vec<u8> {
    zip(&msix_parts(a, signer))
}

/// A signed bundle of packages of one app.
pub fn msixbundle(apps: &[App], version: &str, signer: &mdm_codesign::Signer) -> Vec<u8> {
    let mut files = vec![];
    let mut packages = String::new();
    for a in apps {
        let file = format!("{}_{}.msix", a.name, a.arch);
        packages.push_str(&format!(
            "<Package Type=\"application\" Version=\"{}\" Architecture=\"{}\" FileName=\"{file}\"/>",
            a.version, a.arch
        ));
        files.push((file, msix(a, signer)));
    }
    let manifest = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Bundle xmlns=\"http://schemas.microsoft.com/appx/2013/bundle\" SchemaVersion=\"5.0\"><Identity Name=\"{}\" Publisher=\"{}\" Version=\"{version}\"/><Packages>{packages}</Packages></Bundle>",
        apps[0].name,
        escape(apps[0].publisher),
    )
    .into_bytes();
    files.extend(seal(crate::msix::BUNDLE_MANIFEST, &manifest, signer));
    files.push((crate::msix::BUNDLE_MANIFEST.to_string(), manifest));
    zip(&files)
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
