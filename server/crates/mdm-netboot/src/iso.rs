// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Read single files out of an ISO 9660 image (with Rock Ridge and Joliet names), so a vendor
//! ISO uploaded once to the content store serves its kernel, initrd and package tree by path
//! (PLAN.md, Network boot installs and recovery: Boot images).
//!
//! Read-only and bounded: directory records are checked against the image size, directory depth
//! and entry counts are capped, and paths are matched component by component (no `..`).
//! Windows media are UDF with only a stub ISO 9660 tree; [`Iso::open`] reports that as
//! [`IsoError::Udf`] until the UDF reader lands.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

const SECTOR: u64 = 2048;
const MAX_DEPTH: usize = 32;
const MAX_DIR_BYTES: u32 = 16 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum IsoError {
    #[error("i/o: {0}")]
    Io(#[from] std::io::Error),
    #[error("not an ISO 9660 image")]
    NotIso,
    #[error("UDF-only image (Windows media); not supported yet")]
    Udf,
    #[error("damaged ISO: {0}")]
    Damaged(&'static str),
}

/// Where a file's bytes are inside the image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Extent {
    pub offset: u64,
    pub size: u64,
}

#[derive(Debug, Clone)]
pub struct DirEntry {
    pub name: String,
    pub is_dir: bool,
    pub extent: Extent,
}

#[derive(Debug, Clone, Copy)]
enum Names {
    /// Primary descriptor; Rock Ridge `NM` names used when present.
    Primary,
    /// Joliet supplementary descriptor (UCS-2 names).
    Joliet,
}

pub struct Iso {
    file: File,
    len: u64,
    root: Extent,
    names: Names,
}

impl Iso {
    pub fn open(path: &Path) -> Result<Iso, IsoError> {
        let mut file = File::open(path)?;
        let len = file.metadata()?.len();
        let mut primary = None;
        let mut joliet = None;
        let mut udf = false;
        // Volume descriptors start at sector 16 and end with type 255.
        for i in 16..64u64 {
            if (i + 1) * SECTOR > len {
                break;
            }
            let mut d = [0u8; 2048];
            file.seek(SeekFrom::Start(i * SECTOR))?;
            file.read_exact(&mut d)?;
            match &d[1..6] {
                b"CD001" => {}
                b"NSR02" | b"NSR03" => {
                    udf = true;
                    continue;
                }
                b"BEA01" | b"TEA01" | b"BOOT2" => continue,
                _ => break,
            }
            // Keep scanning past the ISO terminator (type 255): UDF descriptors follow it.
            match d[0] {
                1 if primary.is_none() => primary = Some(root_of(&d, len)?),
                2 if &d[88..90] == b"%/" && matches!(d[90], b'@' | b'C' | b'E') => {
                    joliet = Some(root_of(&d, len)?)
                }
                _ => {}
            }
        }
        let primary = match primary {
            Some(p) => p,
            None if udf => return Err(IsoError::Udf),
            None => return Err(IsoError::NotIso),
        };
        let mut iso = Iso {
            file,
            len,
            root: primary,
            names: Names::Primary,
        };
        // Prefer Rock Ridge names on the primary tree; otherwise Joliet; otherwise plain names.
        let rr = iso
            .read_dir(primary)?
            .iter()
            .any(|e| e.name.chars().any(|c| c.is_ascii_lowercase()));
        if !rr {
            if let Some(j) = joliet {
                iso.root = j;
                iso.names = Names::Joliet;
            } else if udf {
                // A tiny ISO 9660 stub beside UDF (Windows media): the real tree isn't there.
                let entries = iso.read_dir(primary)?;
                if entries.len() <= 2 {
                    return Err(IsoError::Udf);
                }
            }
        }
        Ok(iso)
    }

    pub fn len(&self) -> u64 {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Find a file or directory by a `/`-separated path. Matching is exact on Rock Ridge and
    /// Joliet names and case-insensitive (ignoring `;1` and a trailing dot) on plain names.
    pub fn find(&mut self, path: &str) -> Result<Option<DirEntry>, IsoError> {
        let mut cur = DirEntry {
            name: String::new(),
            is_dir: true,
            extent: self.root,
        };
        let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
        if parts.len() > MAX_DEPTH || parts.iter().any(|p| *p == "." || *p == "..") {
            return Ok(None);
        }
        for part in parts {
            if !cur.is_dir {
                return Ok(None);
            }
            let entries = self.read_dir(cur.extent)?;
            let found = entries
                .iter()
                .find(|e| e.name == part)
                .or_else(|| entries.iter().find(|e| e.name.eq_ignore_ascii_case(part)));
            match found {
                Some(e) => cur = e.clone(),
                None => return Ok(None),
            }
        }
        Ok(Some(cur))
    }

    /// Entries of a directory (without `.` and `..`).
    pub fn list(&mut self, path: &str) -> Result<Option<Vec<DirEntry>>, IsoError> {
        match self.find(path)? {
            Some(d) if d.is_dir => Ok(Some(self.read_dir(d.extent)?)),
            _ => Ok(None),
        }
    }

    /// Read a whole (small) file.
    pub fn read(&mut self, e: &Extent, max: u64) -> Result<Vec<u8>, IsoError> {
        if e.size > max {
            return Err(IsoError::Damaged("file larger than allowed"));
        }
        let mut buf = vec![0u8; e.size as usize];
        self.file.seek(SeekFrom::Start(e.offset))?;
        self.file.read_exact(&mut buf)?;
        Ok(buf)
    }

    fn read_dir(&mut self, ext: Extent) -> Result<Vec<DirEntry>, IsoError> {
        if ext.size > MAX_DIR_BYTES as u64 || ext.offset + ext.size > self.len {
            return Err(IsoError::Damaged("directory out of range"));
        }
        let mut buf = vec![0u8; ext.size as usize];
        self.file.seek(SeekFrom::Start(ext.offset))?;
        self.file.read_exact(&mut buf)?;
        let mut out = Vec::new();
        let mut pos = 0usize;
        while pos < buf.len() {
            let rec_len = buf[pos] as usize;
            if rec_len == 0 {
                // Records don't cross sectors: skip to the next one.
                pos = (pos / SECTOR as usize + 1) * SECTOR as usize;
                continue;
            }
            if rec_len < 34 || pos + rec_len > buf.len() {
                return Err(IsoError::Damaged("bad directory record"));
            }
            let r = &buf[pos..pos + rec_len];
            pos += rec_len;
            let name_len = r[32] as usize;
            if 33 + name_len > r.len() {
                return Err(IsoError::Damaged("bad name length"));
            }
            let raw = &r[33..33 + name_len];
            if raw == [0] || raw == [1] {
                continue; // . and ..
            }
            let lba = u32::from_le_bytes([r[2], r[3], r[4], r[5]]) as u64;
            let size = u32::from_le_bytes([r[10], r[11], r[12], r[13]]) as u64;
            let flags = r[25];
            let offset = lba * SECTOR;
            if offset + size > self.len {
                return Err(IsoError::Damaged("extent out of range"));
            }
            let name = match self.names {
                Names::Joliet => {
                    let units: Vec<u16> = raw
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .map(|c| u16::from_be_bytes(*c))
                        .collect();
                    strip_version(&String::from_utf16_lossy(&units))
                }
                Names::Primary => {
                    // System use area after the name (padded to even length).
                    let su_start = 33 + name_len + (1 - name_len % 2);
                    rock_ridge_name(r.get(su_start..).unwrap_or(&[]))
                        .unwrap_or_else(|| strip_version(&String::from_utf8_lossy(raw)))
                }
            };
            // Multi-extent files (> 4 GiB) repeat the record; only the first part is listed.
            if out.iter().any(|e: &DirEntry| e.name == name) {
                continue;
            }
            out.push(DirEntry {
                name,
                is_dir: flags & 2 != 0,
                extent: Extent { offset, size },
            });
            if out.len() > 100_000 {
                return Err(IsoError::Damaged("too many entries"));
            }
        }
        Ok(out)
    }
}

fn root_of(d: &[u8; 2048], len: u64) -> Result<Extent, IsoError> {
    let r = &d[156..190];
    let lba = u32::from_le_bytes([r[2], r[3], r[4], r[5]]) as u64;
    let size = u32::from_le_bytes([r[10], r[11], r[12], r[13]]) as u64;
    if lba * SECTOR + size > len {
        return Err(IsoError::Damaged("root directory out of range"));
    }
    Ok(Extent {
        offset: lba * SECTOR,
        size,
    })
}

fn strip_version(name: &str) -> String {
    let n = name.split(';').next().unwrap_or(name);
    n.strip_suffix('.').unwrap_or(n).to_string()
}

/// The Rock Ridge alternate name (`NM` entries, possibly split) in a system use area.
fn rock_ridge_name(mut su: &[u8]) -> Option<String> {
    let mut name = Vec::new();
    let mut found = false;
    while su.len() >= 4 {
        let len = su[2] as usize;
        if len < 4 || len > su.len() {
            break;
        }
        if &su[0..2] == b"NM" && len >= 5 {
            let flags = su[4];
            if flags & 0x06 == 0 {
                name.extend_from_slice(&su[5..len]);
                found = true;
            }
            if flags & 1 == 0 {
                break; // no continuation
            }
        }
        su = &su[len..];
    }
    found.then(|| String::from_utf8_lossy(&name).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn tiny_iso(dir: &Path) -> std::path::PathBuf {
        let img = testing::build_iso("casper", &[("vmlinuz", b"hello linux")]);
        let p = dir.join("tiny.iso");
        std::fs::File::create(&p).unwrap().write_all(&img).unwrap();
        p
    }

    #[test]
    fn finds_files_by_rock_ridge_and_plain_names() {
        let dir = std::env::temp_dir().join(format!("mdm-iso-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = tiny_iso(&dir);
        let mut iso = Iso::open(&p).unwrap();
        let e = iso.find("casper/vmlinuz").unwrap().unwrap();
        assert!(!e.is_dir);
        assert_eq!(iso.read(&e.extent, 100).unwrap(), b"hello linux");
        assert!(iso.find("/CASPER/VMLINUZ").unwrap().is_some());
        assert!(iso.find("casper/../casper/vmlinuz").unwrap().is_none());
        assert!(iso.find("casper/initrd").unwrap().is_none());
        assert_eq!(iso.list("casper").unwrap().unwrap().len(), 1);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn rejects_non_iso() {
        let dir = std::env::temp_dir().join(format!("mdm-iso-n-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("x.iso");
        std::fs::write(&p, vec![0u8; 40 * 2048]).unwrap();
        assert!(matches!(Iso::open(&p), Err(IsoError::NotIso)));
        std::fs::remove_dir_all(&dir).ok();
    }
}

/// Build a small ISO 9660 image with Rock Ridge names: one directory holding the given files.
/// For tests of code that serves boot images; not for real media.
#[doc(hidden)]
pub mod testing {
    const S: usize = 2048;

    fn rec(name: &[u8], rr: Option<&str>, lba: u32, size: u32, dir: bool) -> Vec<u8> {
        let mut su = Vec::new();
        if let Some(n) = rr {
            su.extend_from_slice(b"NM");
            su.push(5 + n.len() as u8);
            su.push(1);
            su.push(0);
            su.extend_from_slice(n.as_bytes());
        }
        let pad = 1 - name.len() % 2;
        let len = 33 + name.len() + pad + su.len();
        let len = len + len % 2;
        let mut r = vec![0u8; len];
        r[0] = len as u8;
        r[2..6].copy_from_slice(&lba.to_le_bytes());
        r[6..10].copy_from_slice(&lba.to_be_bytes());
        r[10..14].copy_from_slice(&size.to_le_bytes());
        r[14..18].copy_from_slice(&size.to_be_bytes());
        r[25] = if dir { 2 } else { 0 };
        r[32] = name.len() as u8;
        r[33..33 + name.len()].copy_from_slice(name);
        r[33 + name.len() + pad..33 + name.len() + pad + su.len()].copy_from_slice(&su);
        r
    }

    pub fn build_iso(dir: &str, files: &[(&str, &[u8])]) -> Vec<u8> {
        build_iso_dirs(&[(dir, files)])
    }

    /// Several directories, each with its files; a directory inside another is `a/b`, after `a`.
    pub type Files<'a> = &'a [(&'a str, &'a [u8])];

    pub fn build_iso_dirs(dirs: &[(&str, Files)]) -> Vec<u8> {
        // Layout: 16 PVD, 17 terminator, 18 root, 19.. one sector per directory, then files.
        let first_dir = 19usize;
        let mut next = first_dir + dirs.len();
        let mut placed = vec![];
        for (di, (_, files)) in dirs.iter().enumerate() {
            for (n, d) in files.iter() {
                placed.push((di, *n, *d, next));
                next += d.len().div_ceil(S).max(1);
            }
        }
        let mut img = vec![0u8; next * S];
        img[16 * S] = 1;
        img[16 * S + 1..16 * S + 6].copy_from_slice(b"CD001");
        let root = rec(&[0], None, 18, S as u32, true);
        img[16 * S + 156..16 * S + 190].copy_from_slice(&root[..34]);
        img[17 * S] = 255;
        img[17 * S + 1..17 * S + 6].copy_from_slice(b"CD001");
        let mut put = |sector: usize, recs: Vec<Vec<u8>>| {
            let mut p = sector * S;
            for r in recs {
                img[p..p + r.len()].copy_from_slice(&r);
                p += r.len();
            }
        };
        let mut root_recs = vec![
            rec(&[0], None, 18, S as u32, true),
            rec(&[1], None, 18, S as u32, true),
        ];
        // `a/b` is a directory inside `a`, which is listed too.
        let subdirs = |parent: &str| -> Vec<Vec<u8>> {
            dirs.iter()
                .enumerate()
                .filter_map(|(di, (dir, _))| {
                    let (up, name) = dir.rsplit_once('/').unwrap_or(("", dir));
                    (up == parent).then(|| {
                        let plain = name.to_ascii_uppercase();
                        let lba = (first_dir + di) as u32;
                        rec(plain.as_bytes(), Some(name), lba, S as u32, true)
                    })
                })
                .collect()
        };
        root_recs.extend(subdirs(""));
        put(18, root_recs);
        for (di, (dir, _)) in dirs.iter().enumerate() {
            let lba = first_dir + di;
            let mut recs = vec![
                rec(&[0], None, lba as u32, S as u32, true),
                rec(&[1], None, 18, S as u32, true),
            ];
            recs.extend(subdirs(dir));
            for (_, n, d, flba) in placed.iter().filter(|p| p.0 == di) {
                let plain = format!("{}.;1", n.to_ascii_uppercase().replace('-', "_"));
                recs.push(rec(
                    plain.as_bytes(),
                    Some(n),
                    *flba as u32,
                    d.len() as u32,
                    false,
                ));
            }
            put(lba, recs);
        }
        for (_, _, d, lba) in placed {
            img[lba * S..lba * S + d.len()].copy_from_slice(d);
        }
        img
    }
}
