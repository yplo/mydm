// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Read an APK's identity on the server (PLAN.md, "App lifecycle and internal app store": "the
//! server reads name, version, publisher… from the package").
//!
//! - Package name, version code and name, SDK levels from the binary `AndroidManifest.xml` (AXML).
//! - The app's display name (`<application android:label>`), as a literal or resolved through
//!   `resources.arsc` (default configuration first, then English, then any).
//! - Signing certificates from the APK Signing Block (v3.1, v3, then v2); no v1 (JAR) fallback,
//!   because the agent's minimum SDK (26) always gets a v2+ signature from current build tools.
//!
//! Nothing here verifies signatures: Android does that when it installs. The server records the
//! signing certificate hash so the agent can refuse an APK signed by someone else before installing,
//! and so the QR code can carry the agent's signature checksum.

pub mod xml;

use sha2::{Digest, Sha256};
use std::io::{Read, Seek};

#[derive(Debug, thiserror::Error)]
pub enum ApkError {
    #[error("not a zip archive: {0}")]
    Zip(#[from] zip::result::ZipError),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("AndroidManifest.xml is missing")]
    NoManifest,
    #[error("binary XML is malformed: {0}")]
    Axml(&'static str),
    #[error("manifest has no {0}")]
    Missing(&'static str),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApkInfo {
    pub package_name: String,
    pub version_code: i64,
    pub version_name: Option<String>,
    pub min_sdk: Option<i64>,
    pub target_sdk: Option<i64>,
    /// SHA-256 (hex) of each signing certificate of the newest signature scheme found.
    pub signing_cert_sha256: Vec<String>,
    /// Base64url (no padding) SHA-256 of the first signing certificate, the form Android's
    /// `PROVISIONING_DEVICE_ADMIN_SIGNATURE_CHECKSUM` expects.
    pub signature_checksum: Option<String>,
    /// The app's name as the launcher shows it, when the APK names one.
    pub label: Option<String>,
}

/// Parse an APK from any seekable reader (file or memory).
pub fn parse<R: Read + Seek>(mut r: R) -> Result<ApkInfo, ApkError> {
    let certs = {
        let mut all = Vec::new();
        r.seek(std::io::SeekFrom::Start(0))?;
        r.read_to_end(&mut all)?;
        signing_certificates(&all)
    };
    r.seek(std::io::SeekFrom::Start(0))?;
    let mut zip = zip::ZipArchive::new(r)?;
    let mut manifest = Vec::new();
    zip.by_name("AndroidManifest.xml")
        .map_err(|_| ApkError::NoManifest)?
        .read_to_end(&mut manifest)?;
    let m = parse_manifest(&manifest)?;
    let label = match &m.label {
        Some(Label::Text(t)) => Some(t.clone()),
        Some(Label::Ref(id)) => match zip.by_name("resources.arsc") {
            Ok(mut f) if f.size() <= 64 * 1024 * 1024 => {
                let mut arsc = Vec::new();
                f.read_to_end(&mut arsc)?;
                resolve_string(&arsc, *id)
            }
            _ => None,
        },
        None => None,
    }
    .map(|s| s.trim().chars().take(200).collect::<String>())
    .filter(|s| !s.is_empty());
    let signing_cert_sha256: Vec<String> = certs
        .iter()
        .map(|c| hex::encode(Sha256::digest(c)))
        .collect();
    let signature_checksum = certs.first().map(|c| b64url(&Sha256::digest(c)));
    Ok(ApkInfo {
        package_name: m.package.ok_or(ApkError::Missing("package"))?,
        version_code: m.version_code.ok_or(ApkError::Missing("versionCode"))?,
        version_name: m.version_name,
        min_sdk: m.min_sdk,
        target_sdk: m.target_sdk,
        signing_cert_sha256,
        signature_checksum,
        label,
    })
}

/// The resource ID of the app's icon (`<application android:icon>`) in a binary manifest.
pub fn icon_resource(manifest: &[u8]) -> Result<Option<u32>, ApkError> {
    Ok(parse_manifest(manifest)?.icon)
}

/// The ABIs an APK has native code for: the names of its `lib/<abi>/` folders that hold a file,
/// sorted. Empty for an APK without native code, which runs on every device. Reads only the zip
/// directory, not the files.
pub fn native_abis<R: Read + Seek>(r: R) -> Result<Vec<String>, ApkError> {
    let zip = zip::ZipArchive::new(r)?;
    let mut abis = std::collections::BTreeSet::new();
    for name in zip.file_names() {
        let mut parts = name.splitn(3, '/');
        if let (Some("lib"), Some(abi), Some(file)) = (parts.next(), parts.next(), parts.next()) {
            if !abi.is_empty()
                && !file.is_empty()
                && abi.len() <= 32
                && abi
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
            {
                abis.insert(abi.to_string());
            }
        }
    }
    Ok(abis.into_iter().collect())
}

fn b64url(b: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut s = String::new();
    for ch in b.chunks(3) {
        let n = (ch[0] as u32) << 16
            | (*ch.get(1).unwrap_or(&0) as u32) << 8
            | *ch.get(2).unwrap_or(&0) as u32;
        s.push(T[(n >> 18) as usize & 63] as char);
        s.push(T[(n >> 12) as usize & 63] as char);
        if ch.len() > 1 {
            s.push(T[(n >> 6) as usize & 63] as char);
        }
        if ch.len() > 2 {
            s.push(T[n as usize & 63] as char);
        }
    }
    s
}

#[derive(Default, Debug)]
struct Manifest {
    package: Option<String>,
    version_code: Option<i64>,
    version_name: Option<String>,
    min_sdk: Option<i64>,
    target_sdk: Option<i64>,
    label: Option<Label>,
    /// Resource ID of `<application android:icon>`.
    icon: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Label {
    Text(String),
    /// A resource ID to look up in `resources.arsc`.
    Ref(u32),
}

fn u16_at(b: &[u8], o: usize) -> Result<u16, ApkError> {
    b.get(o..o + 2)
        .map(|x| u16::from_le_bytes([x[0], x[1]]))
        .ok_or(ApkError::Axml("truncated"))
}
fn u32_at(b: &[u8], o: usize) -> Result<u32, ApkError> {
    b.get(o..o + 4)
        .map(|x| u32::from_le_bytes([x[0], x[1], x[2], x[3]]))
        .ok_or(ApkError::Axml("truncated"))
}

const RES_XML: u16 = 0x0003;
const RES_STRING_POOL: u16 = 0x0001;
const RES_XML_RESOURCE_MAP: u16 = 0x0180;
const RES_XML_START_ELEMENT: u16 = 0x0102;

// android:* attribute resource IDs, used when the attribute name string is empty.
const ATTR_VERSION_CODE: u32 = 0x0101_021b;
const ATTR_VERSION_NAME: u32 = 0x0101_021c;
const ATTR_MIN_SDK: u32 = 0x0101_020c;
const ATTR_TARGET_SDK: u32 = 0x0101_0270;
const ATTR_LABEL: u32 = 0x0101_0001;
const ATTR_ICON: u32 = 0x0101_0002;

fn read_string_pool(b: &[u8], start: usize) -> Result<Vec<String>, ApkError> {
    let count = u32_at(b, start + 8)? as usize;
    let flags = u32_at(b, start + 16)?;
    let strings_start = u32_at(b, start + 20)? as usize;
    let header_size = u16_at(b, start + 2)? as usize;
    let utf8 = flags & (1 << 8) != 0;
    if count > 1_000_000 {
        return Err(ApkError::Axml("string pool too large"));
    }
    let mut out = Vec::new();
    // Entries may name the same bytes, so a small file could ask for any amount of memory.
    let mut left = 2 * b.len() + (1 << 20);
    for i in 0..count {
        let off = start + strings_start + u32_at(b, start + header_size + i * 4)? as usize;
        let s = if utf8 {
            // utf16 length (1-2 bytes), then utf8 length (1-2 bytes), then bytes.
            let mut p = off;
            let skip = |p: &mut usize| -> Result<usize, ApkError> {
                let a = *b.get(*p).ok_or(ApkError::Axml("truncated"))? as usize;
                *p += 1;
                if a & 0x80 != 0 {
                    let c = *b.get(*p).ok_or(ApkError::Axml("truncated"))? as usize;
                    *p += 1;
                    Ok(((a & 0x7f) << 8) | c)
                } else {
                    Ok(a)
                }
            };
            skip(&mut p)?;
            let len = skip(&mut p)?;
            String::from_utf8_lossy(b.get(p..p + len).ok_or(ApkError::Axml("truncated"))?)
                .into_owned()
        } else {
            let mut len = u16_at(b, off)? as usize;
            let mut p = off + 2;
            if len & 0x8000 != 0 {
                len = ((len & 0x7fff) << 16) | u16_at(b, p)? as usize;
                p += 2;
            }
            let units: Vec<u16> = (0..len)
                .map(|i| u16_at(b, p + i * 2))
                .collect::<Result<_, _>>()?;
            String::from_utf16_lossy(&units)
        };
        left = left
            .checked_sub(s.len())
            .ok_or(ApkError::Axml("string pool too large"))?;
        out.push(s);
    }
    Ok(out)
}

fn parse_manifest(b: &[u8]) -> Result<Manifest, ApkError> {
    if u16_at(b, 0)? != RES_XML {
        return Err(ApkError::Axml("not binary XML"));
    }
    let mut pos = u16_at(b, 2)? as usize;
    let mut strings: Vec<String> = Vec::new();
    let mut res_ids: Vec<u32> = Vec::new();
    let mut m = Manifest::default();
    while pos + 8 <= b.len() {
        let ty = u16_at(b, pos)?;
        let header = u16_at(b, pos + 2)? as usize;
        let size = u32_at(b, pos + 4)? as usize;
        if size < 8 || pos + size > b.len() {
            return Err(ApkError::Axml("bad chunk size"));
        }
        match ty {
            RES_STRING_POOL => strings = read_string_pool(b, pos)?,
            RES_XML_RESOURCE_MAP => {
                res_ids = (0..(size - header) / 4)
                    .map(|i| u32_at(b, pos + header + i * 4))
                    .collect::<Result<_, _>>()?;
            }
            RES_XML_START_ELEMENT => {
                let ext = pos + header;
                let name = strings
                    .get(u32_at(b, ext + 4)? as usize)
                    .cloned()
                    .unwrap_or_default();
                let attr_start = u16_at(b, ext + 8)? as usize;
                let attr_size = u16_at(b, ext + 10)? as usize;
                let attr_count = u16_at(b, ext + 12)? as usize;
                for i in 0..attr_count {
                    let a = ext + attr_start + i * attr_size;
                    let name_idx = u32_at(b, a + 4)? as usize;
                    let raw = u32_at(b, a + 8)?;
                    let data_type = *b.get(a + 15).ok_or(ApkError::Axml("truncated"))?;
                    let data = u32_at(b, a + 16)?;
                    let attr_name = strings.get(name_idx).cloned().unwrap_or_default();
                    let res_id = res_ids.get(name_idx).copied().unwrap_or(0);
                    let string_val = || -> Option<String> {
                        if raw != u32::MAX {
                            strings.get(raw as usize).cloned()
                        } else if data_type == 0x03 {
                            strings.get(data as usize).cloned()
                        } else {
                            None
                        }
                    };
                    let int_val = || -> Option<i64> {
                        match data_type {
                            0x10 | 0x11 => Some(data as i32 as i64),
                            _ => string_val().and_then(|s| s.trim().parse().ok()),
                        }
                    };
                    match (name.as_str(), attr_name.as_str(), res_id) {
                        ("manifest", "package", _) => m.package = string_val(),
                        ("manifest", "versionCode", _) | ("manifest", _, ATTR_VERSION_CODE) => {
                            m.version_code = int_val()
                        }
                        ("manifest", "versionName", _) | ("manifest", _, ATTR_VERSION_NAME) => {
                            m.version_name = string_val()
                        }
                        ("uses-sdk", "minSdkVersion", _) | ("uses-sdk", _, ATTR_MIN_SDK) => {
                            m.min_sdk = int_val()
                        }
                        ("uses-sdk", "targetSdkVersion", _) | ("uses-sdk", _, ATTR_TARGET_SDK) => {
                            m.target_sdk = int_val()
                        }
                        ("application", "icon", _) | ("application", _, ATTR_ICON) => {
                            m.icon = (data_type == 0x01 && data != 0).then_some(data);
                        }
                        ("application", "label", _) | ("application", _, ATTR_LABEL) => {
                            m.label = match data_type {
                                0x01 if data != 0 => Some(Label::Ref(data)),
                                _ => string_val().map(Label::Text),
                            }
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
        pos += size;
    }
    Ok(m)
}

const RES_TABLE: u16 = 0x0002;
const RES_TABLE_PACKAGE: u16 = 0x0200;
const RES_TABLE_TYPE: u16 = 0x0201;

/// A string resource from `resources.arsc`: the value for the default configuration, else English,
/// else the first one found. References to other resources are followed a few times. `None` when
/// the table can't be read or the resource isn't a string.
pub fn resolve_string(arsc: &[u8], id: u32) -> Option<String> {
    let mut id = id;
    for _ in 0..4 {
        match lookup(arsc, id).ok()?? {
            (0x03, v) => return table_strings(arsc).ok()?.get(v as usize).cloned(),
            (0x01, v) if v != 0 => id = v,
            _ => return None,
        }
    }
    None
}

fn table_strings(b: &[u8]) -> Result<Vec<String>, ApkError> {
    if u16_at(b, 0)? != RES_TABLE {
        return Err(ApkError::Axml("not a resource table"));
    }
    let pos = u16_at(b, 2)? as usize;
    if u16_at(b, pos)? != RES_STRING_POOL {
        return Err(ApkError::Axml("resource table has no string pool"));
    }
    read_string_pool(b, pos)
}

/// The (data type, data) of resource `id`, picking the configuration as [`resolve_string`] says.
fn lookup(b: &[u8], id: u32) -> Result<Option<(u8, u32)>, ApkError> {
    if u16_at(b, 0)? != RES_TABLE {
        return Err(ApkError::Axml("not a resource table"));
    }
    let (pkg_id, type_id, entry) = (id >> 24, ((id >> 16) & 0xff) as u8, (id & 0xffff) as usize);
    // (rank, value): 0 default configuration, 1 English, 2 anything else.
    let mut best: Option<(u8, (u8, u32))> = None;
    let mut pos = u16_at(b, 2)? as usize;
    while pos + 8 <= b.len() {
        let ty = u16_at(b, pos)?;
        let header = u16_at(b, pos + 2)? as usize;
        let size = u32_at(b, pos + 4)? as usize;
        if size < 8 || pos + size > b.len() {
            return Err(ApkError::Axml("bad chunk size"));
        }
        if ty == RES_TABLE_PACKAGE && u32_at(b, pos + 8)? == pkg_id {
            let end = pos + size;
            let mut p = pos + header;
            while p + 8 <= end {
                let cty = u16_at(b, p)?;
                let ch = u16_at(b, p + 2)? as usize;
                let cs = u32_at(b, p + 4)? as usize;
                if cs < 8 || p + cs > end {
                    return Err(ApkError::Axml("bad chunk size"));
                }
                if cty == RES_TABLE_TYPE && b.get(p + 8) == Some(&type_id) {
                    if let Some(v) = type_entry(b, p, ch, entry)? {
                        let rank = config_rank(b, p + 20, p + ch);
                        if best.is_none_or(|(r, _)| rank < r) {
                            best = Some((rank, v));
                        }
                    }
                }
                p += cs;
            }
        }
        pos += size;
    }
    Ok(best.map(|(_, v)| v))
}

/// 0 for the default configuration (all zero after its size field), 1 for English, 2 otherwise.
fn config_rank(b: &[u8], cfg: usize, header_end: usize) -> u8 {
    let size = u32_at(b, cfg).unwrap_or(0) as usize;
    let end = (cfg + size).min(header_end);
    let default = b
        .get(cfg + 4..end)
        .is_some_and(|c| c.iter().all(|x| *x == 0));
    if default {
        0
    } else if b.get(cfg + 8..cfg + 10) == Some(&b"en"[..]) {
        1
    } else {
        2
    }
}

/// Entry `entry` of the type chunk at `p` (header size `h`), if present and a simple value.
fn type_entry(b: &[u8], p: usize, h: usize, entry: usize) -> Result<Option<(u8, u32)>, ApkError> {
    const NO_ENTRY: u32 = 0xffff_ffff;
    let flags = *b.get(p + 9).ok_or(ApkError::Axml("truncated"))?;
    let count = u32_at(b, p + 12)? as usize;
    let entries_start = u32_at(b, p + 16)? as usize;
    let offsets = p + h;
    let off = if flags & 0x01 != 0 {
        // Sparse: (index u16, offset / 4 u16) pairs.
        let mut found = None;
        for i in 0..count {
            if u16_at(b, offsets + i * 4)? as usize == entry {
                found = Some(u16_at(b, offsets + i * 4 + 2)? as u32 * 4);
                break;
            }
        }
        match found {
            Some(o) => o,
            None => return Ok(None),
        }
    } else if entry >= count {
        return Ok(None);
    } else if flags & 0x02 != 0 {
        // 16-bit offsets / 4.
        match u16_at(b, offsets + entry * 2)? {
            0xffff => return Ok(None),
            o => o as u32 * 4,
        }
    } else {
        match u32_at(b, offsets + entry * 4)? {
            NO_ENTRY => return Ok(None),
            o => o,
        }
    };
    let e = p + entries_start + off as usize;
    let eflags = u16_at(b, e + 2)?;
    if eflags & 0x0008 != 0 {
        // Compact entry: key u16, flags u16 (data type in the high byte), data u32.
        return Ok(Some(((eflags >> 8) as u8, u32_at(b, e + 4)?)));
    }
    if eflags & 0x0001 != 0 {
        return Ok(None); // a bag (style, plural…), not a value
    }
    let v = e + u16_at(b, e)? as usize;
    let data_type = *b.get(v + 3).ok_or(ApkError::Axml("truncated"))?;
    Ok(Some((data_type, u32_at(b, v + 4)?)))
}

/// DER certificates of the first signer, from the newest scheme present (v3.1, v3, v2).
pub fn signing_certificates(apk: &[u8]) -> Vec<Vec<u8>> {
    signing_block(apk)
        .and_then(|block| {
            for id in [0x1b93_ad61u32, 0xf053_68c0, 0x7109_871a] {
                if let Some(v) = find_pair(block, id) {
                    if let Some(c) = first_signer_certs(v) {
                        return Some(c);
                    }
                }
            }
            None
        })
        .unwrap_or_default()
}

fn le_u32(b: &[u8], o: usize) -> Option<usize> {
    b.get(o..o + 4)
        .map(|x| u32::from_le_bytes([x[0], x[1], x[2], x[3]]) as usize)
}
fn le_u64(b: &[u8], o: usize) -> Option<usize> {
    b.get(o..o + 8)
        .map(|x| u64::from_le_bytes(x.try_into().unwrap()) as usize)
}

/// The id-value pairs of the APK Signing Block, or None.
fn signing_block(apk: &[u8]) -> Option<&[u8]> {
    // End of central directory: search the last 64 KiB + 22 bytes for its signature.
    let min = apk.len().saturating_sub(65_557);
    let eocd = (min..apk.len().saturating_sub(21))
        .rev()
        .find(|&i| apk[i..i + 4] == [0x50, 0x4b, 0x05, 0x06])?;
    let cd_offset = le_u32(apk, eocd + 16)?;
    if cd_offset < 32
        || cd_offset > apk.len()
        || &apk[cd_offset - 16..cd_offset] != b"APK Sig Block 42"
    {
        return None;
    }
    let size = le_u64(apk, cd_offset - 24)?;
    let start = cd_offset.checked_sub(size)?.checked_sub(8)?;
    if le_u64(apk, start)? != size {
        return None;
    }
    apk.get(start + 8..cd_offset - 24)
}

fn find_pair(block: &[u8], want: u32) -> Option<&[u8]> {
    let mut p = 0;
    while p + 12 <= block.len() {
        let len = le_u64(block, p)?;
        let id = le_u32(block, p + 8)? as u32;
        let end = p.checked_add(8)?.checked_add(len)?;
        if end > block.len() || len < 4 {
            return None;
        }
        if id == want {
            return Some(&block[p + 12..end]);
        }
        p = end;
    }
    None
}

/// Length-prefixed (u32 LE) slice at `p`; returns (slice, next offset).
fn lp(b: &[u8], p: usize) -> Option<(&[u8], usize)> {
    let len = le_u32(b, p)?;
    let s = b.get(p + 4..p.checked_add(4)?.checked_add(len)?)?;
    Some((s, p + 4 + len))
}

fn first_signer_certs(value: &[u8]) -> Option<Vec<Vec<u8>>> {
    let (signers, _) = lp(value, 0)?;
    let (signer, _) = lp(signers, 0)?;
    let (signed_data, _) = lp(signer, 0)?;
    let (_digests, next) = lp(signed_data, 0)?;
    let (certs, _) = lp(signed_data, next)?;
    let mut out = Vec::new();
    let mut p = 0;
    while p < certs.len() {
        let (c, n) = lp(certs, p)?;
        out.push(c.to_vec());
        p = n;
    }
    (!out.is_empty()).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a minimal UTF-16 AXML manifest by hand.
    #[allow(clippy::type_complexity)]
    fn axml(
        attrs: &[(&str, &str, u8, u32)],
        extra_elem: Option<(&str, &[(&str, u8, u32)])>,
    ) -> Vec<u8> {
        let mut names: Vec<String> = vec!["manifest".into()];
        for (n, v, _, _) in attrs {
            names.push((*n).into());
            names.push((*v).into());
        }
        if let Some((e, a)) = extra_elem {
            names.push(e.into());
            for (n, _, _) in a {
                names.push((*n).into());
            }
        }
        let idx = |s: &str| names.iter().position(|x| x == s).unwrap() as u32;
        // string pool
        let mut data = Vec::new();
        let mut offsets = Vec::new();
        for s in &names {
            offsets.push(data.len() as u32);
            let u: Vec<u16> = s.encode_utf16().collect();
            data.extend((u.len() as u16).to_le_bytes());
            for c in u {
                data.extend(c.to_le_bytes());
            }
            data.extend([0, 0]);
        }
        while data.len() % 4 != 0 {
            data.push(0);
        }
        let mut sp = Vec::new();
        let hdr = 28u32;
        let strings_start = hdr + 4 * names.len() as u32;
        sp.extend(RES_STRING_POOL.to_le_bytes());
        sp.extend((hdr as u16).to_le_bytes());
        sp.extend((strings_start + data.len() as u32).to_le_bytes());
        sp.extend((names.len() as u32).to_le_bytes());
        sp.extend(0u32.to_le_bytes());
        sp.extend(0u32.to_le_bytes());
        sp.extend(strings_start.to_le_bytes());
        sp.extend(0u32.to_le_bytes());
        for o in offsets {
            sp.extend(o.to_le_bytes());
        }
        sp.extend(&data);
        let elem = |name: u32, attrs: Vec<(u32, u32, u8, u32)>| {
            let mut e = Vec::new();
            let size = 16 + 20 + 20 * attrs.len() as u32;
            e.extend(RES_XML_START_ELEMENT.to_le_bytes());
            e.extend(16u16.to_le_bytes());
            e.extend(size.to_le_bytes());
            e.extend(1u32.to_le_bytes());
            e.extend(u32::MAX.to_le_bytes());
            e.extend(u32::MAX.to_le_bytes()); // ns
            e.extend(name.to_le_bytes());
            e.extend(20u16.to_le_bytes());
            e.extend(20u16.to_le_bytes());
            e.extend((attrs.len() as u16).to_le_bytes());
            e.extend([0u8; 6]);
            for (n, raw, ty, data) in attrs {
                e.extend(u32::MAX.to_le_bytes());
                e.extend(n.to_le_bytes());
                e.extend(raw.to_le_bytes());
                e.extend(8u16.to_le_bytes());
                e.push(0);
                e.push(ty);
                e.extend(data.to_le_bytes());
            }
            e
        };
        let mut body = sp;
        body.extend(elem(
            idx("manifest"),
            attrs
                .iter()
                .map(|(n, v, ty, d)| {
                    (
                        idx(n),
                        if *ty == 0x03 { idx(v) } else { u32::MAX },
                        *ty,
                        if *ty == 0x03 { idx(v) } else { *d },
                    )
                })
                .collect(),
        ));
        if let Some((e, a)) = extra_elem {
            body.extend(elem(
                idx(e),
                a.iter()
                    .map(|(n, ty, d)| (idx(n), u32::MAX, *ty, *d))
                    .collect(),
            ));
        }
        let mut out = Vec::new();
        out.extend(RES_XML.to_le_bytes());
        out.extend(8u16.to_le_bytes());
        out.extend((8 + body.len() as u32).to_le_bytes());
        out.extend(body);
        out
    }

    #[test]
    fn reads_manifest_fields() {
        let x = axml(
            &[
                ("package", "net.example.app", 0x03, 0),
                ("versionCode", "", 0x10, 42),
                ("versionName", "1.2.3", 0x03, 0),
            ],
            Some((
                "uses-sdk",
                &[("minSdkVersion", 0x10, 26), ("targetSdkVersion", 0x10, 35)],
            )),
        );
        let m = parse_manifest(&x).unwrap();
        assert_eq!(m.package.as_deref(), Some("net.example.app"));
        assert_eq!(m.version_code, Some(42));
        assert_eq!(m.version_name.as_deref(), Some("1.2.3"));
        assert_eq!((m.min_sdk, m.target_sdk), (Some(26), Some(35)));
    }

    #[test]
    fn rejects_garbage() {
        assert!(parse_manifest(b"<manifest/>").is_err());
        assert!(signing_certificates(b"PK\x05\x06").is_empty());
    }

    #[test]
    fn signing_block_roundtrip() {
        // signers[ signer[ signed_data[ digests[], certs[ cert ] ] ] ] inside a v2 pair.
        let lpv = |v: &[u8]| {
            let mut o = (v.len() as u32).to_le_bytes().to_vec();
            o.extend(v);
            o
        };
        let cert = b"fake-der-cert".to_vec();
        let signed = [lpv(&[]), lpv(&lpv(&cert))].concat();
        let value = lpv(&lpv(&lpv(&signed)));
        let mut pair = ((value.len() + 4) as u64).to_le_bytes().to_vec();
        pair.extend(0x7109_871au32.to_le_bytes());
        pair.extend(&value);
        let size = (pair.len() + 8 + 16) as u64;
        let mut apk = b"local-files".to_vec();
        apk.extend(size.to_le_bytes());
        apk.extend(&pair);
        apk.extend(size.to_le_bytes());
        apk.extend(b"APK Sig Block 42");
        let cd = apk.len() as u32;
        apk.extend(b"central-dir");
        apk.extend([0x50, 0x4b, 0x05, 0x06]);
        apk.extend([0u8; 12]);
        apk.extend(cd.to_le_bytes());
        apk.extend([0u8; 2]);
        assert_eq!(signing_certificates(&apk), vec![cert]);
    }
}

#[cfg(test)]
mod abis {
    use std::io::Write;

    fn apk(files: &[&str]) -> std::io::Cursor<Vec<u8>> {
        let mut z = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        for f in files {
            z.start_file(*f, zip::write::SimpleFileOptions::default())
                .unwrap();
            z.write_all(b"x").unwrap();
        }
        let mut c = z.finish().unwrap();
        c.set_position(0);
        c
    }

    #[test]
    fn native_code_folders() {
        let a = apk(&[
            "AndroidManifest.xml",
            "lib/arm64-v8a/libfoo.so",
            "lib/arm64-v8a/libbar.so",
            "lib/x86_64/libfoo.so",
            "lib/readme.txt",
            "assets/lib/x86/no.so",
        ]);
        assert_eq!(super::native_abis(a).unwrap(), ["arm64-v8a", "x86_64"]);
        let none = apk(&["AndroidManifest.xml", "classes.dex"]);
        assert!(super::native_abis(none).unwrap().is_empty());
    }
}

#[cfg(test)]
mod real_apk {
    /// Parses the Android agent's own debug APK when it has been built (android/README.md).
    #[test]
    fn parses_agent_apk_if_built() {
        let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(
            "../../../android/app/build/outputs/apk/offline/debug/mydm-agent-offline-debug.apk",
        );
        let Ok(f) = std::fs::File::open(&p) else {
            return;
        };
        let info = super::parse(f).unwrap();
        assert_eq!(info.package_name, "net.yplo.mydm.agent");
        assert_eq!(info.version_code, 1);
        assert_eq!(info.min_sdk, Some(26));
        assert_eq!(info.signing_cert_sha256.len(), 1, "{info:?}");
        assert_eq!(info.signature_checksum.as_ref().unwrap().len(), 43);
    }
}
