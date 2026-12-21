// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Installers made with Inno Setup: the files are packed one after another into a stream that
//! starts with its own mark. The list of them has another form in every version, so programs are
//! found in the stream by their headers.

use crate::inside::{Held, Holding, Meter, Part, Search, MAX_MEMORY};
use crate::{nsis, pe};
use lzma_rust2::Lzma2Reader;
use std::io::{self, BufReader, Read};
use std::rc::Rc;

pub const MAGIC: &[u8] = b"zlb\x1a";
/// Inno Setup changes the addresses in programs block by block, from the start of each file.
const BLOCK: u32 = 64 << 10;
/// Enough for a program's headers, which start within the first 4 KB.
const HEAD: usize = 12 << 10;
/// Largest program: what says more isn't one.
const MAX_PROGRAM: u64 = 1 << 30;

pub fn search(a: &Part, s: &mut Search) -> io::Result<()> {
    let start = a.read_at(4, 6)?;
    let [kind, next, ..] = start[..] else {
        return Ok(());
    };
    let data = |skip: u64| BufReader::new(a.part(4 + skip, u64::MAX));
    let r: Box<dyn Read + '_> = match kind {
        // LZMA2 gives the size of its window in a byte, and a first block that starts anew.
        0..=40 if next == 1 || next >= 0xe0 => Box::new(lzma2(data(1), kind, &s.meter)?),
        0x5d => Box::new(nsis::lzma(data(5), u64::MAX, &start[..5], &s.meter)?),
        0x78 => Box::new(flate2::read::ZlibDecoder::new(data(0))),
        _ => return Ok(()),
    };
    let mut w = Window {
        r: s.metered(r),
        b: vec![],
        at: 0,
    };
    loop {
        let b = w.ahead(HEAD)?;
        if b.len() < 64 {
            return Ok(());
        }
        // Far enough from the end for the address of the headers to be there.
        let n = b.len() - 63;
        let Some(i) = b[..n].iter().position(|c| *c == b'M') else {
            w.at += n;
            continue;
        };
        w.at += i;
        if w.ahead(2)?.get(1) != Some(&b'Z') {
            w.at += 1;
            continue;
        }
        let b = w.ahead(HEAD)?;
        let mut head = b[..b.len().min(HEAD)].to_vec();
        restore(&mut head, 0);
        match pe::head(&head).filter(|h| (64..=MAX_PROGRAM).contains(&h.size)) {
            Some(h) => {
                let mut file = (&mut w).take(h.size);
                if !h.library {
                    s.file(&mut Restored::new(&mut file))?;
                }
                io::copy(&mut file, &mut io::sink())?;
            }
            None => w.at += 2,
        }
    }
}

/// LZMA2 data, its byte of settings given.
pub fn lzma2<R: Read>(r: R, window: u8, m: &Rc<Meter>) -> io::Result<Holding<Lzma2Reader<R>>> {
    let size = (2 | u64::from(window & 1)) << (window.min(40) / 2 + 11);
    let size = u32::try_from(size).unwrap_or(u32::MAX);
    let _held = Held::new(m, size as u64 + nsis::DECODER)?;
    let r = Lzma2Reader::new_mem_limit(r, size.min(MAX_MEMORY + 1), MAX_MEMORY >> 10, None)?;
    Ok(Holding { r, _held })
}

/// A stream that can be looked at ahead.
struct Window<R> {
    r: R,
    b: Vec<u8>,
    at: usize,
}

impl<R: Read> Window<R> {
    /// The next bytes: at least `n` unless the stream ends.
    fn ahead(&mut self, n: usize) -> io::Result<&[u8]> {
        if self.b.len() - self.at < n {
            self.b.drain(..self.at);
            self.at = 0;
            let more = (n + (256 << 10) - self.b.len()) as u64;
            (&mut self.r).take(more).read_to_end(&mut self.b)?;
        }
        Ok(&self.b[self.at..])
    }
}

impl<R: Read> Read for Window<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let b = &self.b[self.at..];
        if b.is_empty() {
            return self.r.read(buf);
        }
        let n = b.len().min(buf.len());
        buf[..n].copy_from_slice(&b[..n]);
        self.at += n;
        Ok(n)
    }
}

/// Put the addresses of calls and jumps back as they were (Inno Setup 5.3.9 on) in a block that is
/// at `start` in its file.
fn restore(b: &mut [u8], start: u32) {
    let mut i = 0;
    while i + 5 <= b.len() {
        if !matches!(b[i], 0xe8 | 0xe9) {
            i += 1;
            continue;
        }
        if matches!(b[i + 4], 0 | 0xff) {
            let there = u32::from_le_bytes([b[i + 1], b[i + 2], b[i + 3], 0]);
            let to = there.wrapping_sub(start.wrapping_add(i as u32 + 5));
            b[i + 1..i + 4].copy_from_slice(&to.to_le_bytes()[..3]);
            if to & 0x80_0000 != 0 {
                b[i + 4] = !b[i + 4];
            }
        }
        i += 5;
    }
}

/// A program with its addresses put back.
struct Restored<R> {
    r: R,
    b: Vec<u8>,
    at: usize,
    start: u32,
}

impl<R: Read> Restored<R> {
    fn new(r: R) -> Self {
        Restored {
            r,
            b: vec![],
            at: 0,
            start: 0,
        }
    }
}

impl<R: Read> Read for Restored<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.at == self.b.len() {
            self.b.clear();
            self.at = 0;
            (&mut self.r).take(BLOCK as u64).read_to_end(&mut self.b)?;
            restore(&mut self.b, self.start);
            self.start = self.start.wrapping_add(BLOCK);
        }
        let n = (self.b.len() - self.at).min(buf.len());
        buf[..n].copy_from_slice(&self.b[self.at..self.at + n]);
        self.at += n;
        Ok(n)
    }
}
