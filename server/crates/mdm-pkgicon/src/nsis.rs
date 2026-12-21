// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Installers made with NSIS: after the program comes a header and then every file, each behind its
//! length, either packed together in one stream or one by one.

use crate::inside::{Held, Holding, Meter, Part, Search, MAX_MEMORY};
use lzma_rust2::{filter::bcj::BcjReader, LzmaReader};
use std::io::{self, BufReader, Read};
use std::rc::Rc;

/// Four bytes into NSIS' first header.
pub const MAGIC: &[u8] = b"\xef\xbe\xad\xdeNullsoftInst";
const FIRST_HEADER: u64 = 28;
const MAX_FILES: usize = 20_000;
/// What an LZMA decoder needs beside its window.
pub const DECODER: u64 = 1 << 20;

/// LZMA's settings as NSIS writes them, with or without a byte for the filter before them.
fn is_lzma(b: &[u8]) -> bool {
    let plain = |b: &[u8]| b.len() > 6 && b[..3] == [0x5d, 0, 0] && b[5] == 0 && b[6] < 0x80;
    plain(b) || (b.first().is_some_and(|f| *f <= 1) && plain(&b[1..]))
}

fn unpacked<'a>(p: &Part<'a>, m: &Rc<Meter>) -> io::Result<Box<dyn Read + 'a>> {
    let start = p.read_at(0, 8)?;
    let mut r = BufReader::new(p.clone());
    if !is_lzma(&start) {
        // Its own kind of bzip2: not read here.
        if start.len() > 1 && start[0] == b'1' && start[1] < 14 {
            return Err(io::ErrorKind::Unsupported.into());
        }
        return Ok(Box::new(flate2::read::DeflateDecoder::new(r)));
    }
    let mut props = [0; 5];
    if start[0] <= 1 {
        r.read_exact(&mut props[..1])?;
    }
    r.read_exact(&mut props)?;
    let r = lzma(r, u64::MAX, &props, m)?;
    Ok(match start[0] {
        1 => Box::new(BcjReader::new_x86(r, 0)),
        _ => Box::new(r),
    })
}

/// LZMA data, its five bytes of settings given.
pub fn lzma<R: Read>(
    r: R,
    size: u64,
    props: &[u8],
    m: &Rc<Meter>,
) -> io::Result<Holding<LzmaReader<R>>> {
    let [p, dict @ ..]: [u8; 5] = props
        .try_into()
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
    let dict = u32::from_le_bytes(dict);
    if dict > MAX_MEMORY {
        return Err(io::ErrorKind::Unsupported.into());
    }
    let _held = Held::new(m, dict as u64 + DECODER)?;
    let r = LzmaReader::new_with_props(r, size, p, dict, None)?;
    Ok(Holding { r, _held })
}

/// Search the installer whose first header `a` starts with. The answer is how long it is when there
/// is nothing else to find in it.
pub fn search(a: &Part, s: &mut Search) -> io::Result<Option<u64>> {
    let number = |b: Vec<u8>| Some(u32::from_le_bytes(b.try_into().ok()?));
    let total = number(a.read_at(24, 4)?).unwrap_or(0) as u64;
    if total <= FIRST_HEADER {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let body = a.part(FIRST_HEADER, total - FIRST_HEADER);
    let start = body.read_at(0, 8)?;
    if is_lzma(&start) || start.get(3) != Some(&0x80) {
        let mut all = s.metered(unpacked(&body, &s.meter)?);
        for _ in 0..MAX_FILES {
            let mut len = [0; 4];
            // Nothing after the last file.
            if all.read_exact(&mut len).is_err() {
                break;
            }
            let mut file = (&mut all).take(u32::from_le_bytes(len) as u64);
            s.file(&mut file)?;
            io::copy(&mut file, &mut io::sink())?;
        }
        return Ok(Some(total));
    }
    let mut at = 0;
    for _ in 0..MAX_FILES {
        let Some(len) = number(body.read_at(at, 4)?).filter(|_| !s.spent()) else {
            break;
        };
        let (packed, len) = (len >> 31 == 1, (len & 0x7fff_ffff) as u64);
        let mut file = body.part(at + 4, len);
        if packed {
            if let Ok(r) = unpacked(&file, &s.meter) {
                // The others may be fine.
                let _ = s.file(&mut s.metered(r));
            }
        } else if file.read_at(0, 2)? == b"MZ" {
            // An archive that isn't packed again is found by the search through the whole file.
            s.file(&mut file)?;
        }
        at += 4 + len;
    }
    Ok(None)
}
