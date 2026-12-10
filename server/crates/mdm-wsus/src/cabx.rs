// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! A sequential cabinet (MS-CAB) reader. The `cab` crate decompresses a solid folder from its start
//! for every file it opens, which makes reading many files of `wsusscn2.cab` (one LZX folder of
//! ~700 MB) quadratic. This reads each folder once, front to back, and keeps only the files asked
//! for, stopping once it has them. Compression: none and LZX in [`extract`] (what the catalog
//! uses); [`extract_any`] reads MSZIP cabinets through the `cab` crate, per file.

use std::collections::BTreeMap;
use std::io::{self, Read, Seek, SeekFrom};

struct Folder {
    start: u32,
    blocks: u16,
    ctype: u16,
}

struct FileEntry {
    name: String,
    size: u32,
    offset: u32,
    folder: u16,
}

fn u16le(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}
fn u32le(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

fn bad(m: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, m.to_string())
}

fn read_cstr<R: Read>(r: &mut R) -> io::Result<String> {
    let mut out = vec![];
    let mut b = [0u8; 1];
    loop {
        r.read_exact(&mut b)?;
        if b[0] == 0 {
            break;
        }
        out.push(b[0]);
        if out.len() > 1024 {
            return Err(bad("file name too long"));
        }
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

/// Read the files `want` selects, each decompressed folder read at most once.
pub fn extract<R: Read + Seek>(
    mut r: R,
    want: impl Fn(&str) -> bool,
) -> io::Result<BTreeMap<String, Vec<u8>>> {
    let mut h = [0u8; 36];
    r.read_exact(&mut h)?;
    if &h[..4] != b"MSCF" {
        return Err(bad("not a cabinet"));
    }
    let coff_files = u32le(&h, 16);
    let n_folders = u16le(&h, 26);
    let n_files = u16le(&h, 28);
    let flags = u16le(&h, 30);
    let (mut cb_folder, mut cb_data) = (0usize, 0usize);
    if flags & 4 != 0 {
        let mut x = [0u8; 4];
        r.read_exact(&mut x)?;
        let cb_header = u16le(&x, 0) as i64;
        cb_folder = x[2] as usize;
        cb_data = x[3] as usize;
        r.seek(SeekFrom::Current(cb_header))?;
    }
    if flags & 1 != 0 {
        read_cstr(&mut r)?;
        read_cstr(&mut r)?;
    }
    if flags & 2 != 0 {
        read_cstr(&mut r)?;
        read_cstr(&mut r)?;
    }
    let mut folders = vec![];
    for _ in 0..n_folders {
        let mut f = [0u8; 8];
        r.read_exact(&mut f)?;
        if cb_folder > 0 {
            r.seek(SeekFrom::Current(cb_folder as i64))?;
        }
        folders.push(Folder {
            start: u32le(&f, 0),
            blocks: u16le(&f, 4),
            ctype: u16le(&f, 6),
        });
    }
    r.seek(SeekFrom::Start(coff_files as u64))?;
    let mut files = vec![];
    for _ in 0..n_files {
        let mut f = [0u8; 16];
        r.read_exact(&mut f)?;
        let name = read_cstr(&mut r)?;
        files.push(FileEntry {
            size: u32le(&f, 0),
            offset: u32le(&f, 4),
            folder: u16le(&f, 8),
            name,
        });
    }
    let mut out: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for (fi, folder) in folders.iter().enumerate() {
        let mut targets: Vec<&FileEntry> = files
            .iter()
            .filter(|f| f.folder as usize == fi && want(&f.name))
            .collect();
        if targets.is_empty() {
            continue;
        }
        targets.sort_by_key(|f| f.offset);
        let end = targets
            .iter()
            .map(|f| f.offset as u64 + f.size as u64)
            .max()
            .unwrap_or(0);
        for t in &targets {
            out.insert(t.name.clone(), Vec::with_capacity(t.size as usize));
        }
        let kind = folder.ctype & 0x0f;
        let mut lzx = match kind {
            0 => None,
            3 => {
                let window = match (folder.ctype >> 8) & 0x1f {
                    15 => lzxd::WindowSize::KB32,
                    16 => lzxd::WindowSize::KB64,
                    17 => lzxd::WindowSize::KB128,
                    18 => lzxd::WindowSize::KB256,
                    19 => lzxd::WindowSize::KB512,
                    20 => lzxd::WindowSize::MB1,
                    21 => lzxd::WindowSize::MB2,
                    _ => return Err(bad("unsupported LZX window")),
                };
                Some(lzxd::Lzxd::new(window))
            }
            _ => return Err(bad("compression other than none or LZX")),
        };
        r.seek(SeekFrom::Start(folder.start as u64))?;
        let mut pos: u64 = 0;
        let mut data = vec![];
        for _ in 0..folder.blocks {
            if pos >= end {
                break;
            }
            let mut bh = [0u8; 8];
            r.read_exact(&mut bh)?;
            let cb = u16le(&bh, 4) as usize;
            let cb_uncomp = u16le(&bh, 6) as usize;
            if cb_data > 0 {
                r.seek(SeekFrom::Current(cb_data as i64))?;
            }
            data.resize(cb, 0);
            r.read_exact(&mut data)?;
            let block: &[u8] = match lzx.as_mut() {
                None => &data,
                Some(l) => l
                    .decompress_next(&data, cb_uncomp)
                    .map_err(|e| bad(&format!("LZX: {e:?}")))?,
            };
            let (b_start, b_end) = (pos, pos + block.len() as u64);
            for t in &targets {
                let (s, e) = (t.offset as u64, t.offset as u64 + t.size as u64);
                let (from, to) = (s.max(b_start), e.min(b_end));
                if from < to {
                    out.get_mut(&t.name).unwrap().extend_from_slice(
                        &block[(from - b_start) as usize..(to - b_start) as usize],
                    );
                }
            }
            pos = b_end;
        }
        for t in &targets {
            if out[&t.name].len() != t.size as usize {
                return Err(bad(&format!("{} is truncated", t.name)));
            }
        }
    }
    Ok(out)
}

/// [`extract`] for any cabinet: with other compression (MSZIP) the `cab` crate reads each file.
pub fn extract_any<R: Read + Seek>(
    mut r: R,
    want: impl Fn(&str) -> bool,
) -> io::Result<BTreeMap<String, Vec<u8>>> {
    r.seek(SeekFrom::Start(0))?;
    if let Ok(files) = extract(&mut r, &want) {
        return Ok(files);
    }
    r.seek(SeekFrom::Start(0))?;
    let mut cab = cab::Cabinet::new(r)?;
    let names: Vec<String> = cab
        .folder_entries()
        .flat_map(|f| f.file_entries())
        .map(|f| f.name().to_string())
        .filter(|n| want(n))
        .collect();
    let mut out = BTreeMap::new();
    for n in names {
        let mut data = vec![];
        cab.read_file(&n)?.read_to_end(&mut data)?;
        out.insert(n, data);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_an_uncompressed_and_an_mszip_cabinet() {
        // Built with the cab crate for the round trip; LZX is covered by the real catalog in the
        // ignored test below.
        for kind in [cab::CompressionType::None, cab::CompressionType::MsZip] {
            let mut b = cab::CabinetBuilder::new();
            {
                let f = b.add_folder(kind);
                f.add_file("a.txt");
                f.add_file("b.txt");
            }
            let mut w = b.build(io::Cursor::new(Vec::new())).unwrap();
            while let Some(mut fw) = w.next_file().unwrap() {
                let name = fw.file_name().to_string();
                io::Write::write_all(&mut fw, format!("contents of {name}").as_bytes()).unwrap();
            }
            let bytes = w.finish().unwrap().into_inner();
            let got = extract_any(io::Cursor::new(&bytes), |n| n == "b.txt").unwrap();
            assert_eq!(got.len(), 1);
            assert_eq!(got["b.txt"], b"contents of b.txt");
            let plain = extract(io::Cursor::new(&bytes), |n| n == "b.txt");
            assert_eq!(plain.is_ok(), kind == cab::CompressionType::None);
        }
    }

    /// `cargo test -p mdm-wsus -- --ignored` with the lab catalog in place.
    #[test]
    #[ignore]
    fn lab_catalog_index() {
        let f = std::fs::File::open("E:/VirtualMachines/mydm-lab/wsus/wsusscn2.cab").unwrap();
        let got = extract(io::BufReader::new(f), |n| n == "index.xml").unwrap();
        assert!(String::from_utf8_lossy(&got["index.xml"]).contains("package2.cab"));
    }
}
