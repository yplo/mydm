// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! A small read-only SQLite reader: walks the b-tree of one table and decodes its rows. Enough
//! for the winget source index (`Public/index.db` in `source2.msix`), which staging reads to
//! cache the community catalog for offline search (PLAN.md, "Upstream updates", package
//! browser). Pure Rust, no C library; it reads only, never writes, and refuses files it doesn't
//! understand (UTF-16 text, page loops, records past the page) instead of guessing.

use crate::{FeedError, Result};
use std::collections::HashSet;

/// One column value.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Null,
    Int(i64),
    Real(f64),
    Text(String),
    Blob(Vec<u8>),
}

impl Value {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Text(s) => Some(s),
            _ => None,
        }
    }
    pub fn as_int(&self) -> Option<i64> {
        match self {
            Value::Int(i) => Some(*i),
            _ => None,
        }
    }
}

/// One row: the rowid (0 in a `WITHOUT ROWID` table) and its columns in table order. An
/// `INTEGER PRIMARY KEY` column is stored as NULL; read the rowid instead.
#[derive(Debug, Clone, PartialEq)]
pub struct Row {
    pub rowid: i64,
    pub values: Vec<Value>,
}

impl Row {
    pub fn get(&self, i: usize) -> &Value {
        self.values.get(i).unwrap_or(&Value::Null)
    }
}

/// An SQLite database file held in memory.
pub struct Db<'a> {
    bytes: &'a [u8],
    page_size: usize,
    usable: usize,
}

fn bad(msg: impl Into<String>) -> FeedError {
    FeedError::Parse(format!("sqlite: {}", msg.into()))
}

/// SQLite varint: 1 to 9 bytes, big-endian groups of 7 bits, the ninth byte all 8.
fn varint(b: &[u8], at: usize) -> Result<(i64, usize)> {
    let mut v: u64 = 0;
    for i in 0..9 {
        let c = *b.get(at + i).ok_or_else(|| bad("varint past the end"))?;
        if i == 8 {
            v = (v << 8) | c as u64;
            return Ok((v as i64, 9));
        }
        v = (v << 7) | (c & 0x7f) as u64;
        if c & 0x80 == 0 {
            return Ok((v as i64, i + 1));
        }
    }
    unreachable!()
}

fn be(b: &[u8]) -> i64 {
    let mut v: i64 = if b.first().is_some_and(|x| x & 0x80 != 0) {
        -1
    } else {
        0
    };
    for x in b {
        v = (v << 8) | *x as i64;
    }
    v
}

impl<'a> Db<'a> {
    pub fn open(bytes: &'a [u8]) -> Result<Db<'a>> {
        if bytes.len() < 100 || &bytes[..16] != b"SQLite format 3\0" {
            return Err(bad("not an SQLite 3 file"));
        }
        let ps = u16::from_be_bytes([bytes[16], bytes[17]]) as usize;
        let page_size = if ps == 1 { 65536 } else { ps };
        if !(512..=65536).contains(&page_size) || !page_size.is_power_of_two() {
            return Err(bad("page size"));
        }
        let reserved = bytes[20] as usize;
        let encoding = u32::from_be_bytes([bytes[56], bytes[57], bytes[58], bytes[59]]);
        if encoding > 1 {
            return Err(bad("only UTF-8 databases are read"));
        }
        Ok(Db {
            bytes,
            page_size,
            usable: page_size - reserved,
        })
    }

    fn page(&self, n: u32) -> Result<&'a [u8]> {
        if n == 0 {
            return Err(bad("page 0"));
        }
        let start = (n as usize - 1) * self.page_size;
        self.bytes
            .get(start..start + self.page_size)
            .ok_or_else(|| bad(format!("page {n} past the end")))
    }

    /// The root page of a table (or index) by name, from `sqlite_master`.
    pub fn root_page(&self, name: &str) -> Result<u32> {
        for r in self.scan_root(1)? {
            // sqlite_master: type, name, tbl_name, rootpage, sql
            if r.get(1).as_str() == Some(name) {
                return r
                    .get(3)
                    .as_int()
                    .and_then(|p| u32::try_from(p).ok())
                    .ok_or_else(|| bad("rootpage"));
            }
        }
        Err(FeedError::NotFound(format!("table {name}")))
    }

    /// Every row of a table (rowid or `WITHOUT ROWID`).
    pub fn rows(&self, table: &str) -> Result<Vec<Row>> {
        self.scan_root(self.root_page(table)?)
    }

    fn scan_root(&self, root: u32) -> Result<Vec<Row>> {
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        let mut stack = vec![root];
        while let Some(n) = stack.pop() {
            if !seen.insert(n) {
                return Err(bad("page loop"));
            }
            let page = self.page(n)?;
            let h = if n == 1 { 100 } else { 0 };
            let kind = page[h];
            let cells = u16::from_be_bytes([page[h + 3], page[h + 4]]) as usize;
            let interior = matches!(kind, 0x02 | 0x05);
            let hdr = if interior { 12 } else { 8 };
            if !matches!(kind, 0x02 | 0x05 | 0x0a | 0x0d) {
                return Err(bad(format!("page {n} has type {kind}")));
            }
            if interior {
                stack.push(u32::from_be_bytes(
                    page[h + 8..h + 12].try_into().expect("4 bytes"),
                ));
            }
            for i in 0..cells {
                let p = h + hdr + i * 2;
                let at = u16::from_be_bytes(
                    page.get(p..p + 2)
                        .ok_or_else(|| bad("cell pointer"))?
                        .try_into()
                        .expect("2 bytes"),
                ) as usize;
                let mut at = at;
                if interior {
                    let child = page.get(at..at + 4).ok_or_else(|| bad("child pointer"))?;
                    stack.push(u32::from_be_bytes(child.try_into().expect("4 bytes")));
                    at += 4;
                    if kind == 0x05 {
                        continue; // table interior: only a key, no row
                    }
                }
                let (size, l) = varint(page, at)?;
                at += l;
                let mut rowid = 0;
                if kind == 0x0d {
                    let (r, l) = varint(page, at)?;
                    rowid = r;
                    at += l;
                }
                let payload = self.payload(page, at, size as usize, kind == 0x0d)?;
                out.push(Row {
                    rowid,
                    values: record(&payload)?,
                });
            }
        }
        Ok(out)
    }

    /// The whole payload of a cell, following overflow pages.
    fn payload(&self, page: &[u8], at: usize, size: usize, table: bool) -> Result<Vec<u8>> {
        let u = self.usable;
        let x = if table {
            u - 35
        } else {
            ((u - 12) * 64 / 255) - 23
        };
        if size <= x {
            return page
                .get(at..at + size)
                .map(<[u8]>::to_vec)
                .ok_or_else(|| bad("payload past the page"));
        }
        let m = ((u - 12) * 32 / 255) - 23;
        let k = m + ((size - m) % (u - 4));
        let local = if k <= x { k } else { m };
        let mut out = page
            .get(at..at + local)
            .ok_or_else(|| bad("payload past the page"))?
            .to_vec();
        let mut next = u32::from_be_bytes(
            page.get(at + local..at + local + 4)
                .ok_or_else(|| bad("overflow pointer"))?
                .try_into()
                .expect("4 bytes"),
        );
        let mut hops = 0;
        while out.len() < size {
            hops += 1;
            if next == 0 || hops > self.bytes.len() / self.page_size {
                return Err(bad("overflow chain"));
            }
            let p = self.page(next)?;
            next = u32::from_be_bytes(p[..4].try_into().expect("4 bytes"));
            let take = (size - out.len()).min(u - 4);
            out.extend_from_slice(&p[4..4 + take]);
        }
        Ok(out)
    }
}

/// Decode a record: a header of serial types, then the values.
fn record(b: &[u8]) -> Result<Vec<Value>> {
    let (hsize, l) = varint(b, 0)?;
    let hsize = hsize as usize;
    if hsize > b.len() {
        return Err(bad("record header"));
    }
    let mut types = Vec::new();
    let mut at = l;
    while at < hsize {
        let (t, l) = varint(b, at)?;
        types.push(t);
        at += l;
    }
    let mut body = hsize;
    let mut out = Vec::with_capacity(types.len());
    for t in types {
        let len = match t {
            0 | 8 | 9 => 0,
            1..=4 => t as usize,
            5 => 6,
            6 | 7 => 8,
            n if n >= 12 => ((n - 12) / 2) as usize,
            _ => return Err(bad("serial type")),
        };
        let v = b
            .get(body..body + len)
            .ok_or_else(|| bad("record past its payload"))?;
        body += len;
        out.push(match t {
            0 => Value::Null,
            8 => Value::Int(0),
            9 => Value::Int(1),
            1..=6 => Value::Int(be(v)),
            7 => Value::Real(f64::from_bits(u64::from_be_bytes(
                v.try_into().expect("8 bytes"),
            ))),
            n if n % 2 == 0 => Value::Blob(v.to_vec()),
            _ => Value::Text(String::from_utf8_lossy(v).into_owned()),
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varints() {
        assert_eq!(varint(&[0x05], 0).unwrap(), (5, 1));
        assert_eq!(varint(&[0x81, 0x00], 0).unwrap(), (128, 2));
        assert_eq!(varint(&[0xff; 9], 0).unwrap(), (-1, 9));
    }

    #[test]
    fn record_with_every_kind() {
        // header: size 7; NULL, int8, const 1, text(3), blob(2), int16
        let rec = [
            7, 0, 1, 9, 19, 16, 2, 0xfe, b'a', b'b', b'c', 1, 2, 0x01, 0x00,
        ];
        let v = record(&rec).unwrap();
        assert_eq!(
            v,
            vec![
                Value::Null,
                Value::Int(-2),
                Value::Int(1),
                Value::Text("abc".into()),
                Value::Blob(vec![1, 2]),
                Value::Int(256)
            ]
        );
    }

    #[test]
    fn refuses_other_files() {
        assert!(Db::open(b"not a database at all").is_err());
        let mut b = vec![0u8; 512];
        b[..16].copy_from_slice(b"SQLite format 3\0");
        b[16] = 0x02; // 512
        b[56..60].copy_from_slice(&2u32.to_be_bytes()); // UTF-16le
        assert!(Db::open(&b).is_err());
    }
}
