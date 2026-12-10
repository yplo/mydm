// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Read what the console needs from a desktop package when it is uploaded, so an admin never types
//! a product code or package name by hand (PLAN.md, App catalog; README phase 5): the MSI
//! Property table (ProductCode, ProductName, ProductVersion, Manufacturer, UpgradeCode), a .deb's
//! `control` file (Package, Version, Architecture) and an .rpm's header (NAME, VERSION, RELEASE,
//! ARCH). Pure Rust, runs on the Linux server (AGENTS.md: no Windows tools on the server).
//!
//! An MSI also says whether it installs for all users (`ALLUSERS=1`), per user (no `ALLUSERS`) or
//! either (`ALLUSERS=2`, dual-purpose). An EXE is read for its version resource (ProductName,
//! ProductVersion, CompanyName) and recognised as an NSIS, Inno Setup or WiX bundle installer,
//! whose silent switches are known; other EXEs need their switches from the admin.

pub mod build;
pub mod inf;
use serde::Serialize;
use std::io::{Cursor, Read};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("not a package this server can read (MSI, EXE, .deb or .rpm)")]
    Unknown,
    #[error("damaged {0}: {1}")]
    Damaged(&'static str, String),
    #[error("too large to read here ({0} bytes)")]
    TooLarge(u64),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PkgInfo {
    /// `msi`, `exe`, `deb` or `rpm` (the `format` of desktop.applications@1).
    pub format: &'static str,
    /// Display name: ProductName, or the package name.
    pub name: Option<String>,
    /// .deb / .rpm package name.
    pub package_name: Option<String>,
    /// ProductVersion; Version (deb, with any epoch); VERSION-RELEASE (rpm).
    pub version: Option<String>,
    pub product_code: Option<String>,
    pub upgrade_code: Option<String>,
    pub manufacturer: Option<String>,
    pub architecture: Option<String>,
    /// MSI only: `machine` (ALLUSERS=1), `user` (no ALLUSERS: per user unless told otherwise) or
    /// `dual` (ALLUSERS=2, either; MSIINSTALLPERUSER picks).
    pub install_scope: Option<&'static str>,
    /// EXE only: `nsis`, `inno` or `wix-burn` when recognised.
    pub installer: Option<&'static str>,
}

impl PkgInfo {
    fn new(format: &'static str) -> Self {
        PkgInfo {
            format,
            name: None,
            package_name: None,
            version: None,
            product_code: None,
            upgrade_code: None,
            manufacturer: None,
            architecture: None,
            install_scope: None,
            installer: None,
        }
    }
}

/// Recognise and read a package from its bytes.
pub fn inspect(bytes: &[u8]) -> Result<PkgInfo, Error> {
    const CFB: &[u8] = &[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
    if bytes.starts_with(CFB) {
        msi_info(bytes)
    } else if bytes.starts_with(b"!<arch>\n") {
        deb_info(bytes)
    } else if bytes.starts_with(&[0xED, 0xAB, 0xEE, 0xDB]) {
        rpm_info(bytes)
    } else if bytes.starts_with(b"MZ") {
        Ok(exe_info(bytes))
    } else {
        Err(Error::Unknown)
    }
}

/// [`inspect`] a file on disk. An MSI is read in place (compound file, random access); other
/// formats are read into memory only up to `max_in_memory` bytes, larger ones are
/// [`Error::TooLarge`].
pub fn inspect_path(path: &std::path::Path, max_in_memory: u64) -> Result<PkgInfo, Error> {
    let io = |e: std::io::Error| Error::Damaged("file", e.to_string());
    let mut f = std::fs::File::open(path).map_err(io)?;
    let mut head = [0u8; 8];
    let n = f.read(&mut head).map_err(io)?;
    if head[..n].starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]) {
        use std::io::Seek;
        f.rewind().map_err(io)?;
        return msi_info_from(f);
    }
    let len = f.metadata().map_err(io)?.len();
    if len > max_in_memory {
        return Err(Error::TooLarge(len));
    }
    inspect(&std::fs::read(path).map_err(io)?)
}

fn msi_info(bytes: &[u8]) -> Result<PkgInfo, Error> {
    msi_info_from(Cursor::new(bytes))
}

fn msi_info_from<R: Read + std::io::Seek>(r: R) -> Result<PkgInfo, Error> {
    let bad = |e: std::io::Error| Error::Damaged("MSI", e.to_string());
    let mut pkg = msi::Package::open(r).map_err(bad)?;
    let mut info = PkgInfo::new("msi");
    // Summary information Template: "x64", "Arm64", "Intel" (32-bit) or "Intel64".
    info.architecture = pkg.summary_info().arch().map(|a| a.trim().to_string());
    let mut allusers = None;
    let rows = pkg
        .select_rows(msi::Select::table("Property"))
        .map_err(bad)?;
    for row in rows {
        let (Some(k), Some(v)) = (row[0].as_str(), row[1].as_str()) else {
            continue;
        };
        let v = Some(v.trim().to_string());
        match k {
            "ProductCode" => info.product_code = v.map(|c| c.to_ascii_uppercase()),
            "UpgradeCode" => info.upgrade_code = v.map(|c| c.to_ascii_uppercase()),
            "ProductName" => info.name = v,
            "ProductVersion" => info.version = v,
            "Manufacturer" => info.manufacturer = v,
            "ALLUSERS" => allusers = v,
            _ => {}
        }
    }
    // Windows Installer: ALLUSERS=1 per machine, 2 either (MSIINSTALLPERUSER picks), else per user.
    info.install_scope = Some(match allusers.as_deref() {
        Some("1") => "machine",
        Some("2") => "dual",
        _ => "user",
    });
    if info.product_code.is_none() {
        return Err(Error::Damaged("MSI", "no ProductCode property".into()));
    }
    Ok(info)
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect()
}

/// A value from the PE version resource's StringFileInfo: each entry is `wLength, wValueLength,
/// wType (1 = text)`, the key in UTF-16 with a NUL, padding to 4 bytes, then the value.
fn version_string(bytes: &[u8], key: &str) -> Option<String> {
    let mut pat = utf16(key);
    pat.extend([0, 0]);
    let mut from = 0;
    while let Some(i) = find(&bytes[from..], &pat).map(|i| i + from) {
        from = i + 2;
        if i < 6 {
            continue;
        }
        let word = |at: usize| u16::from_le_bytes([bytes[at], bytes[at + 1]]) as usize;
        let (len, vlen, ty) = (word(i - 6), word(i - 4), word(i - 2));
        if ty != 1 || vlen == 0 || vlen > 256 || len < pat.len() + 6 + vlen * 2 {
            continue;
        }
        let start = (i + pat.len()).div_ceil(4) * 4;
        let Some(raw) = bytes.get(start..start + vlen * 2) else {
            continue;
        };
        let (pairs, _) = raw.as_chunks::<2>();
        let units: Vec<u16> = pairs
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .take_while(|u| *u != 0)
            .collect();
        let v = String::from_utf16_lossy(&units).trim().to_string();
        if !v.is_empty() {
            return Some(v);
        }
    }
    None
}

fn exe_info(bytes: &[u8]) -> PkgInfo {
    let mut info = PkgInfo::new("exe");
    info.name = version_string(bytes, "ProductName");
    // FileVersion first: Notepad++ writes "8.991" as ProductVersion but "8.9.9.1" as FileVersion,
    // which is what it registers as DisplayVersion.
    info.version = version_string(bytes, "FileVersion")
        .or_else(|| version_string(bytes, "ProductVersion"))
        .map(|v| v.replace(", ", ".").replace(',', "."));
    info.manufacturer = version_string(bytes, "CompanyName");
    info.installer = if find(bytes, b"NullsoftInst").is_some() {
        Some("nsis")
    } else if find(bytes, b"rDlPtS").is_some() || find(bytes, &utf16("Inno Setup")).is_some() {
        Some("inno")
    } else if find(bytes, b".wixburn").is_some() {
        Some("wix-burn")
    } else {
        None
    };
    info
}

/// Silent switches for a recognised EXE installer: NSIS takes `/S`; Inno Setup
/// `/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP-`, plus `/ALLUSERS` (installers that offer a
/// choice install for everyone; the others ignore it); a WiX bundle `/quiet /norestart`.
pub fn silent_args(installer: &str) -> Vec<&'static str> {
    match installer {
        "nsis" => vec!["/S"],
        "inno" => vec![
            "/VERYSILENT",
            "/SUPPRESSMSGBOXES",
            "/NORESTART",
            "/SP-",
            "/ALLUSERS",
        ],
        "wix-burn" => vec!["/quiet", "/norestart"],
        _ => vec![],
    }
}

/// The members of an `ar` archive (the .deb container).
fn ar_members(bytes: &[u8]) -> Result<Vec<(String, &[u8])>, Error> {
    let bad = |m: &str| Error::Damaged(".deb", m.to_string());
    let mut out = vec![];
    let mut at = 8;
    while at + 60 <= bytes.len() {
        let head = &bytes[at..at + 60];
        let name = String::from_utf8_lossy(&head[..16])
            .trim_end()
            .trim_end_matches('/')
            .to_string();
        let size: usize = String::from_utf8_lossy(&head[48..58])
            .trim()
            .parse()
            .map_err(|_| bad("bad member size"))?;
        let start = at + 60;
        let end = start
            .checked_add(size)
            .filter(|e| *e <= bytes.len())
            .ok_or_else(|| bad("truncated"))?;
        out.push((name, &bytes[start..end]));
        at = end + (size & 1);
    }
    Ok(out)
}

fn decompress(name: &str, data: &[u8]) -> Result<Vec<u8>, Error> {
    let bad = |e: String| Error::Damaged(".deb", e);
    let mut out = vec![];
    if name.ends_with(".gz") {
        flate2::read::GzDecoder::new(data)
            .read_to_end(&mut out)
            .map_err(|e| bad(e.to_string()))?;
    } else if name.ends_with(".xz") {
        lzma_rs::xz_decompress(&mut Cursor::new(data), &mut out).map_err(|e| bad(e.to_string()))?;
    } else if name.ends_with(".zst") {
        ruzstd::decoding::StreamingDecoder::new(data)
            .map_err(|e| bad(e.to_string()))?
            .read_to_end(&mut out)
            .map_err(|e| bad(e.to_string()))?;
    } else if name.ends_with(".tar") {
        out = data.to_vec();
    } else {
        return Err(bad(format!("unknown compression in {name}")));
    }
    Ok(out)
}

fn deb_info(bytes: &[u8]) -> Result<PkgInfo, Error> {
    let members = ar_members(bytes)?;
    let (name, data) = members
        .iter()
        .find(|(n, _)| n.starts_with("control.tar"))
        .ok_or_else(|| Error::Damaged(".deb", "no control.tar".into()))?;
    let tar = decompress(name, data)?;
    let mut archive = tar::Archive::new(Cursor::new(tar));
    let mut control = String::new();
    for entry in archive
        .entries()
        .map_err(|e| Error::Damaged(".deb", e.to_string()))?
    {
        let mut entry = entry.map_err(|e| Error::Damaged(".deb", e.to_string()))?;
        let path = entry
            .path()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        if path.trim_start_matches("./") == "control" {
            entry
                .read_to_string(&mut control)
                .map_err(|e| Error::Damaged(".deb", e.to_string()))?;
            break;
        }
    }
    let field = |k: &str| {
        control.lines().find_map(|l| {
            l.strip_prefix(k)
                .and_then(|r| r.strip_prefix(':'))
                .map(|v| v.trim().to_string())
        })
    };
    let mut info = PkgInfo::new("deb");
    info.package_name = field("Package");
    info.name = info.package_name.clone();
    info.version = field("Version");
    info.architecture = field("Architecture");
    info.manufacturer = field("Maintainer");
    if info.package_name.is_none() {
        return Err(Error::Damaged(".deb", "no Package field".into()));
    }
    Ok(info)
}

fn rpm_info(bytes: &[u8]) -> Result<PkgInfo, Error> {
    let bad = |m: &str| Error::Damaged(".rpm", m.to_string());
    // Header structure at `at`: magic(3) version(1) reserved(4) count(4) size(4), then entries.
    fn header(bytes: &[u8], at: usize) -> Option<(usize, usize, usize)> {
        let h = bytes.get(at..at + 16)?;
        if h[..3] != [0x8E, 0xAD, 0xE8] {
            return None;
        }
        let count = u32::from_be_bytes(h[8..12].try_into().ok()?) as usize;
        let size = u32::from_be_bytes(h[12..16].try_into().ok()?) as usize;
        Some((count, size, at + 16 + count * 16 + size))
    }
    // Lead is 96 bytes; the signature header is padded to 8 bytes.
    let (_, _, end) = header(bytes, 96).ok_or_else(|| bad("no signature header"))?;
    let main = end.div_ceil(8) * 8;
    let (count, size, _) = header(bytes, main).ok_or_else(|| bad("no header"))?;
    let index = main + 16;
    let store = index + count * 16;
    let data = bytes
        .get(store..store + size)
        .ok_or_else(|| bad("truncated header"))?;
    let mut info = PkgInfo::new("rpm");
    let mut release = None;
    for i in 0..count {
        let e = &bytes[index + i * 16..index + i * 16 + 16];
        let tag = u32::from_be_bytes(e[0..4].try_into().unwrap());
        let ty = u32::from_be_bytes(e[4..8].try_into().unwrap());
        let off = u32::from_be_bytes(e[8..12].try_into().unwrap()) as usize;
        // STRING (6) and I18NSTRING (9): NUL-terminated.
        if ty != 6 && ty != 9 {
            continue;
        }
        let Some(rest) = data.get(off..) else {
            continue;
        };
        let s = String::from_utf8_lossy(
            &rest[..rest.iter().position(|b| *b == 0).unwrap_or(rest.len())],
        )
        .into_owned();
        match tag {
            1000 => info.package_name = Some(s),
            1001 => info.version = Some(s),
            1002 => release = Some(s),
            1011 => info.manufacturer = Some(s),
            1022 => info.architecture = Some(s),
            _ => {}
        }
    }
    if let (Some(v), Some(r)) = (&info.version, release) {
        info.version = Some(format!("{v}-{r}"));
    }
    info.name = info.package_name.clone();
    if info.package_name.is_none() {
        return Err(bad("no NAME tag"));
    }
    Ok(info)
}

/// One file out of an MSI's embedded cabinets, by its installed name (e.g. `mdm-agent.exe`):
/// the File table gives the file's key, which is its name inside the cabinet. Used to serve the
/// agent executable to Windows PE from the current signed MSI (PLAN.md, Network boot installs).
pub fn msi_file(bytes: &[u8], name: &str) -> Result<Vec<u8>, Error> {
    let bad = |e: std::io::Error| Error::Damaged("MSI", e.to_string());
    let mut pkg = msi::Package::open(Cursor::new(bytes)).map_err(bad)?;
    let mut key = None;
    for row in pkg.select_rows(msi::Select::table("File")).map_err(bad)? {
        let (Some(k), Some(file_name)) = (row["File"].as_str(), row["FileName"].as_str()) else {
            continue;
        };
        // FileName is "SHORT~1.EXE|long-name.exe" or just the name.
        let long = file_name.rsplit('|').next().unwrap_or(file_name);
        if long.eq_ignore_ascii_case(name) {
            key = Some(k.to_string());
        }
    }
    let key = key.ok_or_else(|| Error::Damaged("MSI", format!("no file {name}")))?;
    let streams: Vec<String> = pkg.streams().collect();
    for s in streams {
        let mut data = Vec::new();
        std::io::Read::read_to_end(&mut pkg.read_stream(&s).map_err(bad)?, &mut data)
            .map_err(bad)?;
        if !data.starts_with(b"MSCF") {
            continue;
        }
        let Ok(mut cab) = cab::Cabinet::new(Cursor::new(data)) else {
            continue;
        };
        if let Ok(mut r) = cab.read_file(&key) {
            let mut out = Vec::new();
            std::io::Read::read_to_end(&mut r, &mut out).map_err(bad)?;
            return Ok(out);
        }
    }
    Err(Error::Damaged(
        "MSI",
        format!("{name} is not in an embedded cabinet"),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_and_exe() {
        assert!(matches!(inspect(b"hello"), Err(Error::Unknown)));
        assert_eq!(inspect(b"MZ\x90\x00").unwrap().format, "exe");
    }

    #[test]
    fn built_rpm_reads_back() {
        let i = inspect(&build::rpm("hello", "1.0", "1.el9", "x86_64")).unwrap();
        assert_eq!(i.format, "rpm");
        assert_eq!(i.package_name.as_deref(), Some("hello"));
        assert_eq!(i.version.as_deref(), Some("1.0-1.el9"));
        assert_eq!(i.architecture.as_deref(), Some("x86_64"));
    }

    /// A StringFileInfo entry as the resource compiler lays it out.
    fn entry(key: &str, value: &str) -> Vec<u8> {
        let k = utf16(key);
        let mut v = utf16(value);
        v.extend([0, 0]);
        let head = 6 + k.len() + 2;
        let pad = head.div_ceil(4) * 4 - head;
        let len = head + pad + v.len();
        let mut out = vec![];
        out.extend((len as u16).to_le_bytes());
        out.extend(((v.len() / 2) as u16).to_le_bytes());
        out.extend(1u16.to_le_bytes());
        out.extend(k);
        out.extend([0, 0]);
        out.extend(vec![0; pad]);
        out.extend(v);
        out.extend(vec![0; len.div_ceil(4) * 4 - len]);
        out
    }

    #[test]
    fn exe_version_resource_and_installer_kind() {
        let mut exe = b"MZ\x90\x00".to_vec();
        exe.extend(vec![0; 12]);
        for (k, v) in [
            ("CompanyName", "Don HO"),
            ("ProductName", "Notepad++"),
            ("FileVersion", "8.9.9.1"),
            ("ProductVersion", "8.991"),
        ] {
            exe.extend(entry(k, v));
        }
        exe.extend(b"\xEF\xBE\xAD\xDENullsoftInst");
        let i = inspect(&exe).unwrap();
        assert_eq!(i.name.as_deref(), Some("Notepad++"));
        assert_eq!(i.version.as_deref(), Some("8.9.9.1"));
        assert_eq!(i.manufacturer.as_deref(), Some("Don HO"));
        assert_eq!(i.installer, Some("nsis"));
        assert_eq!(silent_args("nsis"), ["/S"]);
        assert!(silent_args("inno").contains(&"/ALLUSERS"));
        assert!(silent_args("other").is_empty());
    }

    /// The official installers, when downloaded (set `MDM_PKG_SAMPLES` to their directory):
    /// Notepad++ (NSIS EXE and MSI) and WinMerge (Inno Setup EXE).
    #[test]
    fn official_installers_if_present() {
        let Some(dir) = std::env::var_os("MDM_PKG_SAMPLES") else {
            return;
        };
        for f in std::fs::read_dir(dir).unwrap() {
            let p = f.unwrap().path();
            let name = p.file_name().unwrap().to_string_lossy().to_lowercase();
            if !(name.ends_with(".exe") || name.ends_with(".msi")) {
                continue;
            }
            let i = inspect(&std::fs::read(&p).unwrap()).unwrap();
            if name.starts_with("npp.") && name.ends_with(".exe") {
                assert_eq!(i.installer, Some("nsis"), "{name}");
                assert_eq!(i.name.as_deref(), Some("Notepad++"), "{name}");
            } else if name.starts_with("npp.") {
                assert!(i.name.clone().unwrap().starts_with("Notepad++"));
                assert!(i.product_code.is_some() && i.install_scope.is_some());
            } else if name.starts_with("winmerge") {
                assert_eq!(i.installer, Some("inno"), "{name}");
                assert_eq!(i.name.as_deref(), Some("WinMerge"), "{name}");
            }
            // Both projects put the version in the file name.
            let v = i.version.clone().unwrap_or_default();
            assert!(!v.is_empty() && name.contains(&v), "{name}: {i:?}");
        }
    }

    #[test]
    fn deb_with_gzip_control() {
        // control.tar.gz holding ./control
        let mut tar = tar::Builder::new(Vec::new());
        let control =
            b"Package: htop\nVersion: 1:3.3.0-4\nArchitecture: amd64\nMaintainer: Someone\n";
        let mut h = tar::Header::new_gnu();
        h.set_size(control.len() as u64);
        h.set_mode(0o644);
        h.set_cksum();
        tar.append_data(&mut h, "./control", &control[..]).unwrap();
        let tar = tar.into_inner().unwrap();
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut gz, &tar).unwrap();
        let gz = gz.finish().unwrap();
        let mut deb = b"!<arch>\n".to_vec();
        for (name, data) in [
            ("debian-binary", &b"2.0\n"[..]),
            ("control.tar.gz", &gz[..]),
        ] {
            deb.extend(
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
            deb.extend(data);
            if data.len() % 2 == 1 {
                deb.push(b'\n');
            }
        }
        let i = inspect(&deb).unwrap();
        assert_eq!(i.format, "deb");
        assert_eq!(i.package_name.as_deref(), Some("htop"));
        assert_eq!(i.version.as_deref(), Some("1:3.3.0-4"));
        assert_eq!(i.architecture.as_deref(), Some("amd64"));
    }

    /// The agent MSI from the lab builds (`agent/dist`, in the main checkout), when present.
    #[test]
    fn agent_exe_from_msi_if_present() {
        let dist = std::env::var("MDM_TEST_AGENT_MSI").ok();
        if let Some(b) = dist.and_then(|p| std::fs::read(p).ok()) {
            let exe = msi_file(&b, "mdm-agent.exe").unwrap();
            assert!(exe.starts_with(b"MZ"), "not a PE file");
            assert!(msi_file(&b, "nope.exe").is_err());
        }
    }

    /// The lab packages, when built (`server/deploy/lab-test-packages.sh`).
    #[test]
    fn lab_packages_if_present() {
        let dir =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../.lab/test-packages");
        if let Ok(b) = std::fs::read(dir.join("mydm-lab-app-1.0.0.msi")) {
            let i = inspect(&b).unwrap();
            assert_eq!(i.name.as_deref(), Some("MyDM Lab Test App"));
            assert_eq!(i.version.as_deref(), Some("1.0.0"));
            let code = std::fs::read_to_string(dir.join("product-code-1.0.0.txt")).unwrap();
            assert_eq!(i.product_code.as_deref(), Some(code.trim()));
        }
        if let Ok(b) = std::fs::read(dir.join("mydm-lab-app_1.0.0_all.deb")) {
            let i = inspect(&b).unwrap();
            assert_eq!(i.package_name.as_deref(), Some("mydm-lab-app"));
            assert_eq!(i.version.as_deref(), Some("1.0.0"));
        }
        if let Ok(b) = std::fs::read(dir.join("mydm-lab-app-1.0.0-1.noarch.rpm")) {
            let i = inspect(&b).unwrap();
            assert_eq!(i.package_name.as_deref(), Some("mydm-lab-app"));
            assert_eq!(i.version.as_deref(), Some("1.0.0-1"));
            assert_eq!(i.architecture.as_deref(), Some("noarch"));
        }
    }
}
