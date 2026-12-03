// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Read single files out of a UDF image (Windows installation media, made with `oscdimg -u2`:
//! UDF 1.02 beside a stub ISO 9660 tree), so `bootmgr`, `boot/bcd`, `boot/boot.sdi`,
//! `sources/boot.wim` and `sources/install.wim` are served straight from the uploaded ISO
//! (PLAN.md, Network boot installs and recovery: Boot images).
//!
//! Supported: one physical partition, File Entries and Extended File Entries with short, long
//! or embedded allocation descriptors (files larger than 1 GiB span several extents). Not
//! supported: metadata partitions (UDF 2.50+), virtual and sparable partitions; those images
//! are refused as damaged. Every location is checked against the image size.

use crate::iso::{Extent, IsoError};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

const SECTOR: u64 = 2048;
const MAX_DEPTH: usize = 32;
const MAX_DIR_BYTES: u64 = 16 * 1024 * 1024;
const MAX_EXTENTS: usize = 4096;

#[derive(Debug, Clone)]
pub struct Entry {
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
    /// The file's bytes, in order (empty for embedded data, which `data` holds instead).
    pub extents: Vec<Extent>,
    /// Small files stored inside their File Entry.
    pub data: Option<Vec<u8>>,
}

pub struct Udf {
    file: File,
    len: u64,
    block: u64,
    /// Byte offset of logical block 0 of the partition.
    part_start: u64,
    root_icb: u64,
}

fn le16(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
fn le32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}
fn le64(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}

const DAMAGED: IsoError = IsoError::Damaged("bad UDF structure");

impl Udf {
    pub fn open(path: &Path) -> Result<Udf, IsoError> {
        let mut file = File::open(path)?;
        let len = file.metadata()?.len();
        let mut u = Udf {
            file: File::open(path)?,
            len,
            block: SECTOR,
            part_start: 0,
            root_icb: 0,
        };
        // Anchor Volume Descriptor Pointer at sector 256 (tag 2).
        let avdp = u.sector(&mut file, 256)?;
        if le16(&avdp, 0) != 2 {
            return Err(IsoError::NotIso);
        }
        let mvds_len = le32(&avdp, 16) as u64;
        let mvds_loc = le32(&avdp, 20) as u64;
        let mut part: Option<(u16, u64)> = None;
        let mut lvd: Option<(u64, u32, u64)> = None; // (block size, fsd lbn, fsd partition ref)
        for i in 0..(mvds_len / SECTOR).min(64) {
            let d = u.sector(&mut file, mvds_loc + i)?;
            match le16(&d, 0) {
                5 => {
                    // Partition Descriptor: number at 22, start at 188.
                    part = Some((le16(&d, 22), le32(&d, 188) as u64));
                }
                6 => {
                    // Logical Volume Descriptor: block size at 212, File Set Descriptor long_ad
                    // at 248 (length 4, lbn 4, partition ref 2), partition maps after 440.
                    let map_len = le32(&d, 264);
                    let nmaps = le32(&d, 268);
                    if nmaps != 1 || map_len < 6 || d[440] != 1 {
                        return Err(IsoError::Damaged(
                            "UDF image with metadata or virtual partitions (UDF 2.50+) is not supported",
                        ));
                    }
                    lvd = Some((le32(&d, 212) as u64, le32(&d, 252), le16(&d, 256) as u64));
                }
                8 => break, // Terminating Descriptor
                _ => {}
            }
        }
        let ((_, start), (block, fsd_lbn, _)) = (part.ok_or(DAMAGED)?, lvd.ok_or(DAMAGED)?);
        if block != SECTOR {
            return Err(IsoError::Damaged("UDF block size other than 2048"));
        }
        u.block = block;
        u.part_start = start * SECTOR;
        // File Set Descriptor (tag 256): root directory ICB long_ad at 400.
        let fsd = u.read_at(u.lbn(fsd_lbn as u64)?, SECTOR as usize)?;
        if le16(&fsd, 0) != 256 {
            return Err(DAMAGED);
        }
        u.root_icb = le32(&fsd, 404) as u64;
        Ok(u)
    }

    fn sector(&self, file: &mut File, n: u64) -> Result<Vec<u8>, IsoError> {
        if (n + 1) * SECTOR > self.len {
            return Err(DAMAGED);
        }
        let mut b = vec![0u8; SECTOR as usize];
        file.seek(SeekFrom::Start(n * SECTOR))?;
        file.read_exact(&mut b)?;
        Ok(b)
    }

    fn lbn(&self, n: u64) -> Result<u64, IsoError> {
        let off = self.part_start + n * self.block;
        if off >= self.len {
            return Err(DAMAGED);
        }
        Ok(off)
    }

    fn read_at(&mut self, offset: u64, len: usize) -> Result<Vec<u8>, IsoError> {
        if offset + len as u64 > self.len {
            return Err(DAMAGED);
        }
        let mut b = vec![0u8; len];
        self.file.seek(SeekFrom::Start(offset))?;
        self.file.read_exact(&mut b)?;
        Ok(b)
    }

    /// Read a File Entry (261) or Extended File Entry (266) at a logical block.
    fn entry(&mut self, icb_lbn: u64, name: String) -> Result<Entry, IsoError> {
        let fe = self.read_at(self.lbn(icb_lbn)?, SECTOR as usize)?;
        let tag = le16(&fe, 0);
        let (l_ea_at, l_ad_at, base) = match tag {
            261 => (168, 172, 176),
            266 => (208, 212, 216),
            _ => return Err(DAMAGED),
        };
        let file_type = fe[16 + 11];
        let flags = le16(&fe, 16 + 18);
        let size = le64(&fe, 56);
        let l_ea = le32(&fe, l_ea_at) as usize;
        let l_ad = le32(&fe, l_ad_at) as usize;
        let start = base + l_ea;
        if start + l_ad > fe.len() {
            return Err(DAMAGED);
        }
        let ads = &fe[start..start + l_ad];
        let mut extents = vec![];
        let mut data = None;
        match flags & 7 {
            0 => {
                for a in ads.as_chunks::<8>().0 {
                    let raw = le32(a, 0);
                    let (kind, len) = (raw >> 30, (raw & 0x3FFF_FFFF) as u64);
                    if len == 0 {
                        break;
                    }
                    if kind == 3 {
                        return Err(IsoError::Damaged("continued UDF allocation descriptors"));
                    }
                    extents.push(Extent {
                        offset: self.lbn(le32(a, 4) as u64)?,
                        size: len,
                    });
                }
            }
            1 => {
                for a in ads.as_chunks::<16>().0 {
                    let raw = le32(a, 0);
                    let (kind, len) = (raw >> 30, (raw & 0x3FFF_FFFF) as u64);
                    if len == 0 {
                        break;
                    }
                    if kind == 3 {
                        return Err(IsoError::Damaged("continued UDF allocation descriptors"));
                    }
                    extents.push(Extent {
                        offset: self.lbn(le32(a, 4) as u64)?,
                        size: len,
                    });
                }
            }
            3 => data = Some(ads.to_vec()),
            _ => return Err(IsoError::Damaged("unsupported UDF allocation descriptors")),
        }
        if extents.len() > MAX_EXTENTS || extents.iter().any(|e| e.offset + e.size > self.len) {
            return Err(DAMAGED);
        }
        // Trim the last extent to the file size.
        let mut left = size;
        for e in &mut extents {
            e.size = e.size.min(left);
            left -= e.size;
        }
        extents.retain(|e| e.size > 0);
        Ok(Entry {
            name,
            is_dir: file_type == 4,
            size,
            extents,
            data,
        })
    }

    fn contents(&mut self, e: &Entry, max: u64) -> Result<Vec<u8>, IsoError> {
        if e.size > max {
            return Err(IsoError::Damaged("file larger than allowed"));
        }
        if let Some(d) = &e.data {
            return Ok(d[..(e.size as usize).min(d.len())].to_vec());
        }
        let mut out = Vec::with_capacity(e.size as usize);
        for x in &e.extents {
            out.extend(self.read_at(x.offset, x.size as usize)?);
        }
        Ok(out)
    }

    fn read_dir(&mut self, dir: &Entry) -> Result<Vec<Entry>, IsoError> {
        let buf = self.contents(dir, MAX_DIR_BYTES)?;
        let mut out = vec![];
        let mut p = 0usize;
        while p + 38 <= buf.len() {
            if le16(&buf, p) != 257 {
                break;
            }
            let chars = buf[p + 18];
            let l_fi = buf[p + 19] as usize;
            let icb = le32(&buf, p + 20 + 4) as u64;
            let l_iu = le16(&buf, p + 36) as usize;
            let name_at = p + 38 + l_iu;
            let end = name_at + l_fi;
            if end > buf.len() {
                return Err(DAMAGED);
            }
            let deleted = chars & 4 != 0;
            let parent = chars & 8 != 0;
            if !deleted && !parent && l_fi > 0 {
                let name = dstring(&buf[name_at..end]);
                out.push(self.entry(icb, name)?);
                if out.len() > 100_000 {
                    return Err(IsoError::Damaged("too many entries"));
                }
            }
            p = (end + 3) & !3; // padded to 4 bytes
        }
        Ok(out)
    }

    fn root(&mut self) -> Result<Entry, IsoError> {
        self.entry(self.root_icb, String::new())
    }

    /// Find a file or directory by a `/`-separated path (exact name first, then any case).
    pub fn find(&mut self, path: &str) -> Result<Option<Entry>, IsoError> {
        let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
        if parts.len() > MAX_DEPTH || parts.iter().any(|p| *p == "." || *p == "..") {
            return Ok(None);
        }
        let mut cur = self.root()?;
        for part in parts {
            if !cur.is_dir {
                return Ok(None);
            }
            let entries = self.read_dir(&cur)?;
            let found = entries.iter().position(|e| e.name == part).or_else(|| {
                entries
                    .iter()
                    .position(|e| e.name.eq_ignore_ascii_case(part))
            });
            match found {
                Some(i) => cur = entries.into_iter().nth(i).unwrap(),
                None => return Ok(None),
            }
        }
        Ok(Some(cur))
    }

    pub fn list(&mut self, path: &str) -> Result<Option<Vec<Entry>>, IsoError> {
        match self.find(path)? {
            Some(d) if d.is_dir => Ok(Some(self.read_dir(&d)?)),
            _ => Ok(None),
        }
    }
}

/// OSTA compressed Unicode: first byte 8 (Latin-1) or 16 (UTF-16BE).
fn dstring(b: &[u8]) -> String {
    match b.first() {
        Some(8) => b[1..].iter().map(|c| *c as char).collect(),
        Some(16) => {
            let units: Vec<u16> = b[1..]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_be_bytes(*c))
                .collect();
            String::from_utf16_lossy(&units)
        }
        _ => String::from_utf8_lossy(b).into_owned(),
    }
}
