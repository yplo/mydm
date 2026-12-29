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
//! whose silent switches are known; other EXEs need their switches from the admin. MSIX and APPX
//! packages and bundles: see [`msix`].

pub mod build;
pub mod inf;
pub mod msix;
use serde::Serialize;
use std::io::{Cursor, Read, Seek, SeekFrom};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("not a package this server can read (MSI, EXE, MSIX, .deb or .rpm)")]
    Unknown,
    #[error("damaged {0}: {1}")]
    Damaged(&'static str, String),
    /// Readable, but not one to install.
    #[error("{0}")]
    Refused(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PkgInfo {
    /// `msi`, `exe`, `deb` or `rpm` (the `format` of desktop.applications@1), or `msix`
    /// (windows.msix_app@1).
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
    /// MSIX only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub msix: Option<msix::Msix>,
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
            msix: None,
        }
    }
}

/// Recognise and read a package from its bytes.
pub fn inspect(bytes: &[u8]) -> Result<PkgInfo, Error> {
    const CFB: &[u8] = &[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
    if bytes.starts_with(CFB) {
        msi_info(bytes)
    } else if bytes.starts_with(b"!<arch>\n") {
        deb_info(Cursor::new(bytes))
    } else if bytes.starts_with(&[0xED, 0xAB, 0xEE, 0xDB]) {
        rpm_info(bytes)
    } else if bytes.starts_with(b"MZ") {
        Ok(exe_info(bytes, bytes))
    } else if bytes.starts_with(ZIP) && msix::is_msix(Cursor::new(bytes)) {
        msix_info(Cursor::new(bytes))
    } else {
        Err(Error::Unknown)
    }
}

/// The start of a zip file.
const ZIP: &[u8] = b"PK\x03\x04";

fn msix_info<R: Read + Seek>(r: R) -> Result<PkgInfo, Error> {
    let m = msix::read(r)?;
    let mut info = PkgInfo::new("msix");
    info.name = Some(m.display_name.clone().unwrap_or_else(|| m.name.clone()));
    info.package_name = Some(m.name.clone());
    info.version = Some(m.version.clone());
    info.manufacturer = m.publisher_display_name.clone();
    info.architecture = match m.architectures.as_slice() {
        [one] => Some(one.clone()),
        _ => None,
    };
    info.msix = Some(m);
    Ok(info)
}

/// Most of an EXE or .rpm that is read into memory. An .rpm's header and an EXE installer's own
/// program come first; what follows is what it installs.
const START_MAX: u64 = 64 << 20;
/// Largest `control.tar` of a .deb, packed and unpacked, and largest version resource of an EXE.
const PART_MAX: u64 = 32 << 20;

/// [`inspect`] a file on disk, of any size: an MSI and a .deb are read in place, of the others only
/// the start and, for an EXE, its version resource, wherever that is.
pub fn inspect_path(path: &std::path::Path) -> Result<PkgInfo, Error> {
    let io = |e: std::io::Error| Error::Damaged("file", e.to_string());
    let mut f = std::fs::File::open(path).map_err(io)?;
    let mut head = Vec::new();
    f.by_ref().take(8).read_to_end(&mut head).map_err(io)?;
    f.rewind().map_err(io)?;
    if head.starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]) {
        return msi_info_from(f);
    }
    if head.starts_with(b"!<arch>\n") {
        return deb_info(f);
    }
    if head.starts_with(ZIP) {
        return if msix::is_msix(&f) {
            msix_info(f)
        } else {
            Err(Error::Unknown)
        };
    }
    let mut start = Vec::new();
    f.by_ref()
        .take(START_MAX)
        .read_to_end(&mut start)
        .map_err(io)?;
    if start.starts_with(b"MZ") && f.metadata().map_err(io)?.len() > START_MAX {
        let version = version_resource(&mut f, &start);
        return Ok(exe_info(&start, version.as_deref().unwrap_or(&start)));
    }
    inspect(&start)
}

/// The version resource of an EXE, found through its section table and resource directory.
/// `start` is the beginning of the file, with its headers.
fn version_resource<R: Read + Seek>(f: &mut R, start: &[u8]) -> Option<Vec<u8>> {
    const RT_VERSION: u32 = 16;
    let u16_at = |at: usize| Some(u16::from_le_bytes(start.get(at..at + 2)?.try_into().ok()?));
    let u32_at = |at: usize| Some(u32::from_le_bytes(start.get(at..at + 4)?.try_into().ok()?));
    let pe = u32_at(0x3C)? as usize;
    if start.get(pe..pe.checked_add(4)?)? != b"PE\0\0" {
        return None;
    }
    let optional = pe + 24;
    let directories = optional + if u16_at(optional)? == 0x20B { 112 } else { 96 };
    let resources = u32_at(directories + 2 * 8)?;
    let sections = optional + u16_at(pe + 20)? as usize;
    // Where in the file an address of the loaded program is.
    let offset = |rva: u32| {
        (0..u16_at(pe + 6)? as usize).find_map(|i| {
            let s = sections + i * 40;
            let (va, size, raw) = (u32_at(s + 12)?, u32_at(s + 16)?, u32_at(s + 20)?);
            (rva >= va && rva - va < size).then(|| raw as u64 + (rva - va) as u64)
        })
    };
    let mut read = |at: u64, len: u64| {
        f.seek(SeekFrom::Start(at)).ok()?;
        let mut out = Vec::new();
        f.take(len).read_to_end(&mut out).ok()?;
        (out.len() as u64 == len).then_some(out)
    };
    let word = |b: &[u8], at: usize| u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]]);
    let base = offset(resources)?;
    // Three levels: type, name, language. A directory is 16 bytes with its counts at the end, then
    // 8 bytes for each entry: an id, and where it leads (high bit: another directory).
    let mut at = 0u32;
    for level in 0..3 {
        let head = read(base + at as u64, 16)?;
        let counts = word(&head, 12);
        let entries = read(
            base + at as u64 + 16,
            ((counts & 0xFFFF) + (counts >> 16)) as u64 * 8,
        )?;
        let entry = entries
            .as_chunks::<8>()
            .0
            .iter()
            .find(|e| level > 0 || word(*e, 0) == RT_VERSION)?;
        let to = word(entry, 4);
        if (to & 0x8000_0000 != 0) != (level < 2) {
            return None;
        }
        at = to & 0x7FFF_FFFF;
    }
    let data = read(base + at as u64, 8)?;
    let len = word(&data, 4) as u64;
    if len > PART_MAX {
        return None;
    }
    read(offset(word(&data, 0))?, len)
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

/// `version` is where the version resource is looked for.
fn exe_info(bytes: &[u8], version: &[u8]) -> PkgInfo {
    let mut info = PkgInfo::new("exe");
    info.name = version_string(version, "ProductName");
    // FileVersion first: Notepad++ writes "8.991" as ProductVersion but "8.9.9.1" as FileVersion,
    // which is what it registers as DisplayVersion.
    info.version = version_string(version, "FileVersion")
        .or_else(|| version_string(version, "ProductVersion"))
        .map(|v| v.replace(", ", ".").replace(',', "."));
    info.manufacturer = version_string(version, "CompanyName");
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

/// The `control.tar.*` of a .deb (an `ar` archive), with its name. The other members are skipped,
/// not read.
fn control_tar<R: Read + Seek>(mut r: R) -> Result<(String, Vec<u8>), Error> {
    let bad = |m: &str| Error::Damaged(".deb", m.to_string());
    let io = |e: std::io::Error| Error::Damaged(".deb", e.to_string());
    let mut at = 8;
    loop {
        r.seek(SeekFrom::Start(at)).map_err(io)?;
        let mut head = Vec::new();
        r.by_ref().take(60).read_to_end(&mut head).map_err(io)?;
        if head.len() < 60 {
            return Err(bad("no control.tar"));
        }
        let name = String::from_utf8_lossy(&head[..16])
            .trim_end()
            .trim_end_matches('/')
            .to_string();
        let size: u64 = String::from_utf8_lossy(&head[48..58])
            .trim()
            .parse()
            .map_err(|_| bad("bad member size"))?;
        if name.starts_with("control.tar") {
            if size > PART_MAX {
                return Err(bad("control.tar is too large"));
            }
            let mut data = Vec::new();
            r.by_ref().take(size).read_to_end(&mut data).map_err(io)?;
            if data.len() as u64 != size {
                return Err(bad("truncated"));
            }
            return Ok((name, data));
        }
        at += 60 + size + (size & 1);
    }
}

/// Keeps what is written to it, up to [`PART_MAX`].
struct Bounded(Vec<u8>);

impl std::io::Write for Bounded {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if (self.0.len() + data.len()) as u64 > PART_MAX {
            return Err(std::io::Error::other("unpacks to too much"));
        }
        self.0.extend_from_slice(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn decompress(name: &str, data: &[u8]) -> Result<Vec<u8>, Error> {
    let bad = |e: String| Error::Damaged(".deb", e);
    let mut out = Bounded(vec![]);
    if name.ends_with(".gz") {
        std::io::copy(&mut flate2::read::GzDecoder::new(data), &mut out)
            .map_err(|e| bad(e.to_string()))?;
    } else if name.ends_with(".xz") {
        lzma_rs::xz_decompress(&mut Cursor::new(data), &mut out).map_err(|e| bad(e.to_string()))?;
    } else if name.ends_with(".zst") {
        let mut from =
            ruzstd::decoding::StreamingDecoder::new(data).map_err(|e| bad(e.to_string()))?;
        std::io::copy(&mut from, &mut out).map_err(|e| bad(e.to_string()))?;
    } else if name.ends_with(".tar") {
        return Ok(data.to_vec());
    } else {
        return Err(bad(format!("unknown compression in {name}")));
    }
    Ok(out.0)
}

fn deb_info<R: Read + Seek>(r: R) -> Result<PkgInfo, Error> {
    let (name, data) = control_tar(r)?;
    let tar = decompress(&name, &data)?;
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

    /// A file with `parts` at their offsets and nothing in between, larger than what is read into
    /// memory.
    fn large_file(name: &str, parts: &[(u64, &[u8])]) -> std::path::PathBuf {
        use std::io::Write;
        let path = std::env::temp_dir().join(format!("mdm-pkginfo-{}-{name}", std::process::id()));
        let mut f = std::fs::File::create(&path).unwrap();
        for (at, data) in parts {
            f.seek(SeekFrom::Start(*at)).unwrap();
            f.write_all(data).unwrap();
        }
        f.set_len(3 * START_MAX).unwrap();
        path
    }

    /// A PE file whose only section, the resources, is at `raw` of the file.
    fn exe_headers(raw: u32) -> Vec<u8> {
        let mut b = vec![0u8; 0x200];
        let mut put = |at: usize, v: &[u8]| b[at..at + v.len()].copy_from_slice(v);
        put(0, b"MZ");
        put(0x3C, &0x80u32.to_le_bytes());
        put(0x80, b"PE\0\0");
        put(0x86, &1u16.to_le_bytes());
        put(0x94, &240u16.to_le_bytes());
        put(0x98, &0x20Bu16.to_le_bytes());
        put(0x98 + 112 + 16, &0x1000u32.to_le_bytes());
        let section = 0x98 + 240;
        put(section + 12, &0x1000u32.to_le_bytes());
        put(section + 16, &0x10_0000u32.to_le_bytes());
        put(section + 20, &raw.to_le_bytes());
        b
    }

    #[test]
    fn a_large_exe_is_read_from_its_start_and_its_version_resource() {
        let raw = 2 * START_MAX as u32;
        let mut exe = exe_headers(raw);
        exe.extend(b"NullsoftInst");
        let mut resources = vec![];
        // Icons first, then the version: its name and its language each have a directory.
        let directory = |entries: &[(u32, u32)]| {
            let mut d = vec![0u8; 14];
            d.extend((entries.len() as u16).to_le_bytes());
            for (id, to) in entries {
                d.extend(id.to_le_bytes());
                d.extend(to.to_le_bytes());
            }
            d
        };
        resources.extend(directory(&[(3, 0x8000_0F00), (16, 0x8000_0020)]));
        resources.extend(directory(&[(1, 0x8000_0038)]));
        resources.extend(directory(&[(1033, 0x50)]));
        let version = [
            entry("ProductName", "Large App"),
            entry("FileVersion", "4.5"),
        ]
        .concat();
        resources.extend(0x1100u32.to_le_bytes());
        resources.extend((version.len() as u32).to_le_bytes());
        resources.resize(0x100, 0);
        resources.extend(&version);
        let path = large_file("app.exe", &[(0, &exe), (raw as u64, &resources)]);
        let i = inspect_path(&path);
        std::fs::remove_file(&path).unwrap();
        let i = i.unwrap();
        assert_eq!(i.name.as_deref(), Some("Large App"));
        assert_eq!(i.version.as_deref(), Some("4.5"));
        assert_eq!(i.installer, Some("nsis"));

        // Damaged directories lead nowhere and do no harm.
        for at in 0..resources.len().min(0x58) {
            let mut bad = resources.clone();
            bad[at] ^= 0xFF;
            let mut file = exe_headers(0x200);
            file.extend(&bad);
            version_resource(&mut Cursor::new(&file), &file);
        }
    }

    #[test]
    fn a_large_deb_and_rpm_are_read_from_their_headers() {
        let rpm = large_file("a.rpm", &[(0, &build::rpm("hello", "1.0", "1", "noarch"))]);
        let i = inspect_path(&rpm);
        std::fs::remove_file(&rpm).unwrap();
        assert_eq!(i.unwrap().package_name.as_deref(), Some("hello"));

        let mut tar = tar::Builder::new(Vec::new());
        let control = b"Package: big\nVersion: 2\n";
        let mut h = tar::Header::new_gnu();
        h.set_size(control.len() as u64);
        h.set_cksum();
        tar.append_data(&mut h, "./control", &control[..]).unwrap();
        let tar = tar.into_inner().unwrap();
        let member =
            |name: &str, size: u64| format!("{name:<16}{:<32}{size:<10}`\n", "0").into_bytes();
        // The data comes first here, to show that it is stepped over.
        let head = [b"!<arch>\n".to_vec(), member("data.tar.xz", 2 * START_MAX)].concat();
        let last = [member("control.tar", tar.len() as u64), tar].concat();
        let deb = large_file("a.deb", &[(0, &head), (68 + 2 * START_MAX, &last)]);
        let i = inspect_path(&deb);
        std::fs::remove_file(&deb).unwrap();
        assert_eq!(i.unwrap().package_name.as_deref(), Some("big"));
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
