// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Zip archives and APKs. The usual library keeps hundreds of bytes for every file an archive lists,
//! and makes room for as many as it claims; here the list is read as it is, up to a size, and every
//! file takes a few numbers. Encrypted archives, parts of one and zip64 (for more than 4 GB) are left out.

use crate::inside::Part;
use std::io::{self, BufReader, Read};

/// Largest list of files: over 100,000 of them.
const MAX_LIST: u64 = 16 << 20;
/// How far from the end the last record may be: a signature can follow the archive.
const MAX_TAIL: u64 = 1 << 20;
const END: usize = 22;
const LISTED: usize = 46;

#[derive(Clone, Copy)]
pub struct Entry {
    name: (u32, u16),
    flags: u16,
    method: u16,
    packed: u32,
    at: u32,
}

pub struct Zip<'a> {
    file: Part<'a>,
    /// The list as it is in the archive: the names are in it.
    list: Vec<u8>,
    pub entries: Vec<Entry>,
    /// Bytes before the archive that its addresses don't count.
    before: u64,
}

fn bad() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

fn u16_at(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

impl<'a> Zip<'a> {
    pub fn open(file: &Part<'a>) -> io::Result<Self> {
        let size = file.len();
        let from = size.saturating_sub(MAX_TAIL);
        let tail = file.read_at(from, MAX_TAIL as usize)?;
        // The last one, whose list starts as a list does.
        let found = (0..(tail.len() + 1).saturating_sub(END))
            .rev()
            .find_map(|i| {
                if !tail[i..].starts_with(b"PK\x05\x06") {
                    return None;
                }
                let (len, at) = (u32_at(&tail, i + 12) as u64, u32_at(&tail, i + 16) as u64);
                let start = (from + i as u64).checked_sub(len)?;
                let first = file.read_at(start, 4).ok()?;
                (first == b"PK\x01\x02").then_some((start, len, start.checked_sub(at)?))
            });
        let (start, len, before) = found.ok_or_else(bad)?;
        if len > MAX_LIST {
            return Err(bad());
        }
        let list = file.read_at(start, len as usize)?;
        let (mut entries, mut i) = (vec![], 0);
        while list.len() - i >= LISTED && list[i..].starts_with(b"PK\x01\x02") {
            let name = u16_at(&list, i + 28);
            entries.push(Entry {
                name: ((i + LISTED) as u32, name),
                flags: u16_at(&list, i + 8),
                method: u16_at(&list, i + 10),
                packed: u32_at(&list, i + 20),
                at: u32_at(&list, i + 42),
            });
            let more = u16_at(&list, i + 30) as usize + u16_at(&list, i + 32) as usize;
            i += LISTED + name as usize + more;
            if i > list.len() {
                return Err(bad());
            }
        }
        Ok(Zip {
            file: file.clone(),
            list,
            entries,
            before,
        })
    }

    pub fn name(&self, e: &Entry) -> &str {
        let at = e.name.0 as usize;
        let b = self.list.get(at..at + e.name.1 as usize);
        std::str::from_utf8(b.unwrap_or_default()).unwrap_or_default()
    }

    pub fn read(&self, e: &Entry) -> io::Result<Box<dyn Read + 'a>> {
        // A size or address of all ones is in a zip64 record.
        if e.flags & 1 != 0 || e.packed == u32::MAX || e.at == u32::MAX {
            return Err(io::ErrorKind::Unsupported.into());
        }
        let at = self.before + e.at as u64;
        let head = self.file.read_at(at, 30)?;
        if head.len() < 30 || !head.starts_with(b"PK\x03\x04") {
            return Err(bad());
        }
        let skip = 30 + u16_at(&head, 26) as u64 + u16_at(&head, 28) as u64;
        let r = BufReader::new(self.file.part(at + skip, e.packed as u64));
        match e.method {
            0 => Ok(Box::new(r)),
            8 => Ok(Box::new(flate2::bufread::DeflateDecoder::new(r))),
            _ => Err(io::ErrorKind::Unsupported.into()),
        }
    }

    /// A file by its name, at most `max` bytes.
    pub fn file(&self, name: &str, max: u64) -> Option<Vec<u8>> {
        let e = self.entries.iter().find(|e| self.name(e) == name)?;
        let mut out = Vec::new();
        self.read(e)
            .ok()?
            .take(max + 1)
            .read_to_end(&mut out)
            .ok()?;
        (out.len() as u64 <= max).then_some(out)
    }
}
