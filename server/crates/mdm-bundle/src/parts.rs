// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Bundles in fixed-size parts (docs/design/network-edge-and-staging-sites.md, "Multipart
//! transfers"): every part is exactly `part_size` bytes except the last, which holds the rest.
//! Over HTTPS the server fixes the part size when an upload starts and takes the parts in any
//! order; on removable media [`split`] writes `<stem>.part0001…` and an index `<stem>.parts.json`
//! with each part's SHA-256, and [`join`] puts them back together, naming the first part that is
//! missing or damaged. The index is not signed: the joined bundle is checked as a whole by
//! [`crate::read`] like any other, and the part hashes only tell which part to copy again.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

/// The index format this build writes and reads.
pub const PARTS_FORMAT: u32 = 1;

/// How many parts a bundle of `size` bytes takes.
pub fn count(size: u64, part_size: u64) -> u64 {
    if part_size == 0 {
        return 0;
    }
    size.div_ceil(part_size)
}

/// The exact length of part `n` (from 0), or `None` when there is no such part.
pub fn len(size: u64, part_size: u64, n: u64) -> Option<u64> {
    if n >= count(size, part_size) {
        return None;
    }
    Some(part_size.min(size - n * part_size))
}

/// The index of a split bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Index {
    pub parts_format: u32,
    /// The whole bundle's file name, as it was split.
    pub name: String,
    pub size: u64,
    pub sha256: String,
    pub part_size: u64,
    /// Each part's SHA-256, in order.
    pub parts: Vec<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum PartsError {
    #[error("not a parts index: {0}")]
    Format(String),
    #[error("parts index format {0} is newer than this build reads ({PARTS_FORMAT})")]
    Newer(u32),
    #[error("part {0} is missing")]
    Missing(u64),
    #[error("part {0} is damaged (wrong size or SHA-256): copy it again")]
    Damaged(u64),
    #[error("the joined bundle doesn't match the index")]
    Whole,
    #[error("{0}")]
    Io(#[from] std::io::Error),
}

/// The file name of part `n` (from 0) of `stem`: `<stem>.part0001` for the first.
pub fn part_name(stem: &str, n: u64) -> String {
    format!("{stem}.part{:04}", n + 1)
}

fn hex(h: Sha256) -> String {
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// Split `bundle` into parts of `part_size` bytes in `out_dir`, with the index beside them
/// (`<stem>.parts.json`, `stem` = the bundle's file name). Returns the index.
pub fn split(bundle: &Path, part_size: u64, out_dir: &Path) -> Result<Index, PartsError> {
    if part_size == 0 {
        return Err(PartsError::Format("part size 0".into()));
    }
    let name = bundle
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .ok_or_else(|| PartsError::Format("no file name".into()))?;
    std::fs::create_dir_all(out_dir)?;
    let size = std::fs::metadata(bundle)?.len();
    let mut input = std::fs::File::open(bundle)?;
    let mut whole = Sha256::new();
    let mut parts = vec![];
    let mut buf = vec![0u8; 1024 * 1024];
    for n in 0..count(size, part_size) {
        let want = len(size, part_size, n).unwrap_or(0);
        let mut out = std::fs::File::create(out_dir.join(part_name(&name, n)))?;
        let mut h = Sha256::new();
        let mut left = want;
        while left > 0 {
            let take = left.min(buf.len() as u64) as usize;
            input.read_exact(&mut buf[..take])?;
            h.update(&buf[..take]);
            whole.update(&buf[..take]);
            out.write_all(&buf[..take])?;
            left -= take as u64;
        }
        out.sync_all()?;
        parts.push(hex(h));
    }
    let index = Index {
        parts_format: PARTS_FORMAT,
        name: name.clone(),
        size,
        sha256: hex(whole),
        part_size,
        parts,
    };
    let json = serde_json::to_vec_pretty(&index).map_err(|e| PartsError::Format(e.to_string()))?;
    std::fs::write(out_dir.join(format!("{name}.parts.json")), json)?;
    Ok(index)
}

/// Read a parts index.
pub fn read_index(path: &Path) -> Result<Index, PartsError> {
    let b = std::fs::read(path)?;
    let v: serde_json::Value =
        serde_json::from_slice(&b).map_err(|e| PartsError::Format(e.to_string()))?;
    let f = v["parts_format"]
        .as_u64()
        .ok_or_else(|| PartsError::Format("no parts_format".into()))? as u32;
    if f > PARTS_FORMAT {
        return Err(PartsError::Newer(f));
    }
    let i: Index = serde_json::from_value(v).map_err(|e| PartsError::Format(e.to_string()))?;
    if i.parts.len() as u64 != count(i.size, i.part_size) {
        return Err(PartsError::Format(
            "part count doesn't fit size and part size".into(),
        ));
    }
    Ok(i)
}

/// Join the parts named by `index` (found by `part_path(n)`) into `out`, checking each part and
/// then the whole; on any failure `out` is removed.
pub fn join(
    index: &Index,
    part_path: impl Fn(u64) -> PathBuf,
    out: &Path,
) -> Result<(), PartsError> {
    let r = join_inner(index, &part_path, out);
    if r.is_err() {
        let _ = std::fs::remove_file(out);
    }
    r
}

fn join_inner(
    index: &Index,
    part_path: &impl Fn(u64) -> PathBuf,
    out: &Path,
) -> Result<(), PartsError> {
    // Every part first, so a missing or damaged one is named before anything is written.
    for (n, want) in index.parts.iter().enumerate() {
        let n = n as u64;
        let p = part_path(n);
        let meta = std::fs::metadata(&p).map_err(|_| PartsError::Missing(n))?;
        if Some(meta.len()) != len(index.size, index.part_size, n) {
            return Err(PartsError::Damaged(n));
        }
        if &file_sha256(&p)? != want {
            return Err(PartsError::Damaged(n));
        }
    }
    let mut w = std::fs::File::create(out)?;
    let mut whole = Sha256::new();
    let mut buf = vec![0u8; 1024 * 1024];
    for n in 0..index.parts.len() as u64 {
        let mut f = std::fs::File::open(part_path(n))?;
        loop {
            let k = f.read(&mut buf)?;
            if k == 0 {
                break;
            }
            whole.update(&buf[..k]);
            w.write_all(&buf[..k])?;
        }
    }
    w.sync_all()?;
    if hex(whole) != index.sha256 {
        return Err(PartsError::Whole);
    }
    Ok(())
}

/// Largest part size: 4 GiB. Media formatted FAT32 hold files up to 4 GiB less one byte, so
/// parts for those are cut at 4095 MiB.
pub const MAX_PART: u64 = 4 << 30;

/// Several files read as one stream, in order, seekable: a bundle's parts read in place, without
/// joining them into another copy first (4 GiB parts would need that much more disk).
pub struct Chain {
    files: Vec<(PathBuf, u64)>,
    /// (index of the open file, the file) and the position in the whole.
    open: Option<(usize, std::fs::File)>,
    pos: u64,
}

impl Chain {
    pub fn new(paths: Vec<PathBuf>) -> std::io::Result<Chain> {
        let mut files = vec![];
        for p in paths {
            let len = std::fs::metadata(&p)?.len();
            files.push((p, len));
        }
        Ok(Chain {
            files,
            open: None,
            pos: 0,
        })
    }

    /// The length of the whole.
    pub fn len(&self) -> u64 {
        self.files.iter().map(|f| f.1).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Which file holds `pos`, and the offset in it.
    fn locate(&self, pos: u64) -> Option<(usize, u64)> {
        let mut start = 0;
        for (i, (_, len)) in self.files.iter().enumerate() {
            if pos < start + len {
                return Some((i, pos - start));
            }
            start += len;
        }
        None
    }
}

impl Read for Chain {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        use std::io::Seek;
        loop {
            let Some((i, off)) = self.locate(self.pos) else {
                return Ok(0);
            };
            if self.open.as_ref().map(|o| o.0) != Some(i) {
                let mut f = std::fs::File::open(&self.files[i].0)?;
                f.seek(std::io::SeekFrom::Start(off))?;
                self.open = Some((i, f));
            }
            let n = self.open.as_mut().expect("opened above").1.read(buf)?;
            if n == 0 {
                // The file is shorter than it was: move on rather than spin.
                self.open = None;
                self.pos += 1;
                continue;
            }
            self.pos += n as u64;
            return Ok(n);
        }
    }
}

impl std::io::Seek for Chain {
    fn seek(&mut self, to: std::io::SeekFrom) -> std::io::Result<u64> {
        let new = match to {
            std::io::SeekFrom::Start(p) => p as i128,
            std::io::SeekFrom::End(d) => self.len() as i128 + d as i128,
            std::io::SeekFrom::Current(d) => self.pos as i128 + d as i128,
        };
        if new < 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "before the start",
            ));
        }
        self.pos = new as u64;
        self.open = None;
        Ok(self.pos)
    }
}

/// The SHA-256 of a file, in hex.
pub fn file_sha256(p: &Path) -> std::io::Result<String> {
    let mut f = std::fs::File::open(p)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1024 * 1024];
    loop {
        let k = f.read(&mut buf)?;
        if k == 0 {
            break;
        }
        h.update(&buf[..k]);
    }
    Ok(hex(h))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("mdm-parts-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn a_chain_reads_and_seeks_across_files() {
        use std::io::Seek;
        let d = tmp("chain");
        let data: Vec<u8> = (0..1000u32).map(|i| (i % 253) as u8).collect();
        let mut paths = vec![];
        for (n, c) in data.chunks(300).enumerate() {
            let p = d.join(format!("p{n}"));
            std::fs::write(&p, c).unwrap();
            paths.push(p);
        }
        let mut c = Chain::new(paths).unwrap();
        assert_eq!(c.len(), 1000);
        let mut all = vec![];
        c.read_to_end(&mut all).unwrap();
        assert_eq!(all, data);
        c.seek(std::io::SeekFrom::Start(299)).unwrap();
        let mut two = [0u8; 2];
        c.read_exact(&mut two).unwrap();
        assert_eq!(two, [data[299], data[300]]);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn sizes() {
        assert_eq!(count(10, 4), 3);
        assert_eq!(count(8, 4), 2);
        assert_eq!(count(1, 4), 1);
        assert_eq!(len(10, 4, 0), Some(4));
        assert_eq!(len(10, 4, 2), Some(2));
        assert_eq!(len(10, 4, 3), None);
        assert_eq!(len(8, 4, 1), Some(4));
    }

    #[test]
    fn split_and_join_round_trip_and_name_the_bad_part() {
        let d = tmp("rt");
        let data: Vec<u8> = (0..10_000u32).map(|i| (i % 251) as u8).collect();
        let bundle = d.join("results-7.tar");
        std::fs::write(&bundle, &data).unwrap();
        let out = d.join("media");
        let idx = split(&bundle, 4096, &out).unwrap();
        assert_eq!(idx.parts.len(), 3);
        assert_eq!(
            std::fs::metadata(out.join("results-7.tar.part0003"))
                .unwrap()
                .len(),
            10_000 - 8192
        );
        let idx = read_index(&out.join("results-7.tar.parts.json")).unwrap();
        let part = |n| out.join(part_name("results-7.tar", n));
        let joined = d.join("joined.tar");
        join(&idx, part, &joined).unwrap();
        assert_eq!(std::fs::read(&joined).unwrap(), data);

        // A damaged second part is named, and nothing is left behind.
        let mut b = std::fs::read(part(1)).unwrap();
        b[10] ^= 1;
        std::fs::write(part(1), &b).unwrap();
        let _ = std::fs::remove_file(&joined);
        assert!(matches!(
            join(&idx, part, &joined),
            Err(PartsError::Damaged(1))
        ));
        assert!(!joined.exists());
        std::fs::remove_file(part(2)).unwrap();
        b[10] ^= 1;
        std::fs::write(part(1), &b).unwrap();
        assert!(matches!(
            join(&idx, part, &joined),
            Err(PartsError::Missing(2))
        ));
        let _ = std::fs::remove_dir_all(&d);
    }
}
