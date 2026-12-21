// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! 7-Zip archives: a header at the end says how the files were packed. Only what is needed to
//! unpack them in order is read of it.

use crate::inno::lzma2;
use crate::inside::{Meter, Part, Search};
use crate::nsis::lzma;
use lzma_rust2::filter::{bcj::BcjReader, bcj2::Bcj2Reader, delta::DeltaReader};
use std::io::{self, BufReader, Read};
use std::rc::Rc;

const MAX_HEADER: u64 = 16 << 20;
/// Steps (decoders and filters) to one stream, and streams in an archive.
const MAX_CODERS: usize = 8;
const MAX_FOLDERS: usize = 10_000;
/// Files in all of an archive: each is only a size until it is unpacked.
const MAX_FILES: usize = 200_000;

fn bad() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

/// The header, read byte by byte. A false count runs into its end.
struct Header<'b>(&'b [u8]);

impl Header<'_> {
    fn byte(&mut self) -> io::Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn take(&mut self, n: u64) -> io::Result<&[u8]> {
        let n = usize::try_from(n)
            .ok()
            .filter(|n| *n <= self.0.len())
            .ok_or_else(bad)?;
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }

    /// A number in up to nine bytes: the leading ones of the first say how many follow.
    fn number(&mut self) -> io::Result<u64> {
        let first = self.byte()?;
        let more = first.leading_ones() as usize;
        let mut b = [0; 8];
        b[..more].copy_from_slice(self.take(more as u64)?);
        let top = match more {
            0..=6 => (first as u64 & (0x7f >> more)) << (8 * more),
            _ => 0,
        };
        Ok(u64::from_le_bytes(b) | top)
    }

    /// How many of something follow, each of at least a byte.
    fn count(&mut self) -> io::Result<usize> {
        match usize::try_from(self.number()?) {
            Ok(n) if n <= self.0.len() => Ok(n),
            _ => Err(bad()),
        }
    }

    fn expect(&mut self, id: u8) -> io::Result<()> {
        (self.byte()? == id).then_some(()).ok_or_else(bad)
    }

    /// Skip the checksums of `n` things.
    fn checksums(&mut self, n: usize) -> io::Result<()> {
        let mut given = n as u64;
        if self.byte()? == 0 {
            let bits = self.take(n.div_ceil(8) as u64)?;
            given = bits.iter().map(|b| b.count_ones() as u64).sum();
        }
        self.take(given * 4).map(|_| ())
    }
}

struct Coder {
    id: Vec<u8>,
    props: Vec<u8>,
    /// Which of the folder's inputs are this coder's.
    inputs: std::ops::Range<usize>,
    size: u64,
}

/// Files packed together into one stream, through one coder after another.
struct Folder {
    coders: Vec<Coder>,
    /// (input, the coder it comes from)
    pairs: Vec<(usize, usize)>,
    /// (input, the packed stream it comes from)
    packed: Vec<(usize, usize)>,
    files: Vec<u64>,
}

struct Streams {
    /// Where the packed streams are: (start, length).
    packed: Vec<(u64, u64)>,
    folders: Vec<Folder>,
}

fn streams(h: &mut Header) -> io::Result<Streams> {
    h.expect(6)?;
    let mut at = h.number()?;
    let n = h.count()?;
    h.expect(9)?;
    if n > 4 * MAX_FOLDERS {
        return Err(bad());
    }
    let mut packed = vec![];
    for _ in 0..n {
        let len = h.number()?;
        packed.push((at, len));
        at = at.checked_add(len).ok_or_else(bad)?;
    }
    let mut id = h.byte()?;
    if id == 10 {
        h.checksums(n)?;
        id = h.byte()?;
    }
    if id != 0 {
        return Err(bad());
    }
    h.expect(7)?;
    h.expect(11)?;
    let n = h.count()?;
    if n > MAX_FOLDERS || h.byte()? != 0 {
        return Err(bad());
    }
    let mut folders = vec![];
    let mut stream = 0;
    for _ in 0..n {
        folders.push(folder(h, &mut stream)?);
    }
    h.expect(12)?;
    for f in &mut folders {
        for c in &mut f.coders {
            c.size = h.number()?;
        }
        f.files = vec![f.size()?];
    }
    let mut id = h.byte()?;
    if id == 10 {
        h.checksums(n)?;
        id = h.byte()?;
    }
    if id == 0 {
        id = h.byte().unwrap_or(0);
    }
    if id == 8 {
        let mut id = h.byte()?;
        if id == 13 {
            // Counted over all: a folder says how many it has before any of them is there.
            let mut left = MAX_FILES;
            for f in &mut folders {
                let n = h.count()?;
                left = left.checked_sub(n).ok_or_else(bad)?;
                f.files = vec![0; n];
            }
            id = h.byte()?;
        }
        // The last size of a folder is what is left.
        for f in &mut folders {
            let mut left = f.size()?;
            let last = f.files.len().saturating_sub(1);
            for (i, len) in f.files.iter_mut().enumerate() {
                *len = if i < last && id == 9 {
                    h.number()?
                } else {
                    left
                };
                left = left.checked_sub(*len).ok_or_else(bad)?;
            }
        }
    }
    Ok(Streams { packed, folders })
}

fn folder(h: &mut Header, stream: &mut usize) -> io::Result<Folder> {
    let n = h.count()?;
    if !(1..=MAX_CODERS).contains(&n) {
        return Err(bad());
    }
    let mut coders = vec![];
    let mut inputs = 0;
    for _ in 0..n {
        let flags = h.byte()?;
        let id = h.take((flags & 15) as u64)?.to_vec();
        let mut mine = 1;
        if flags & 16 != 0 {
            mine = h.count()?;
            // Only one output: a coder with more is an old form nobody writes.
            if mine > 4 || h.number()? != 1 {
                return Err(bad());
            }
        }
        let mut props = vec![];
        if flags & 32 != 0 {
            let len = h.number()?;
            props = h.take(len)?.to_vec();
        }
        if flags & 0x80 != 0 {
            return Err(bad());
        }
        coders.push(Coder {
            id,
            props,
            inputs: inputs..inputs + mine,
            size: 0,
        });
        inputs += mine;
    }
    let mut pairs = vec![];
    for _ in 1..n {
        pairs.push((h.number()? as usize, h.number()? as usize));
    }
    let open = inputs.checked_sub(pairs.len()).ok_or_else(bad)?;
    let mut packed = vec![];
    for _ in 0..open {
        let input = match open {
            1 => (0..inputs)
                .find(|i| pairs.iter().all(|p| p.0 != *i))
                .ok_or_else(bad)?,
            _ => h.number()? as usize,
        };
        packed.push((input, *stream));
        *stream += 1;
    }
    Ok(Folder {
        coders,
        pairs,
        packed,
        files: vec![],
    })
}

impl Folder {
    /// The coder whose output is the files: no other reads it.
    fn last(&self) -> io::Result<usize> {
        (0..self.coders.len())
            .find(|c| self.pairs.iter().all(|p| p.1 != *c))
            .ok_or_else(bad)
    }

    fn size(&self) -> io::Result<u64> {
        Ok(self.coders[self.last()?].size)
    }

    fn unpacked<'a>(
        &self,
        data: &Part<'a>,
        packed: &[(u64, u64)],
        m: &Rc<Meter>,
    ) -> io::Result<Box<dyn Read + 'a>> {
        self.output(self.last()?, data, packed, m, &mut 0)
    }

    /// What coder `c` makes of its inputs. `steps` ends pairs that lead in a circle.
    fn output<'a>(
        &self,
        c: usize,
        data: &Part<'a>,
        packed: &[(u64, u64)],
        m: &Rc<Meter>,
        steps: &mut usize,
    ) -> io::Result<Box<dyn Read + 'a>> {
        *steps += 1;
        let c = self.coders.get(c).filter(|_| *steps <= MAX_CODERS);
        let c = c.ok_or_else(bad)?;
        let mut inputs: Vec<Box<dyn Read + 'a>> = vec![];
        for i in c.inputs.clone() {
            if let Some(p) = self.pairs.iter().find(|p| p.0 == i) {
                inputs.push(self.output(p.1, data, packed, m, steps)?);
            } else {
                let s = self.packed.iter().find(|p| p.0 == i).ok_or_else(bad)?.1;
                let (at, len) = *packed.get(s).ok_or_else(bad)?;
                inputs.push(Box::new(BufReader::new(data.part(at, len))));
            }
        }
        if c.id == [3, 3, 1, 0x1b] {
            return Ok(Box::new(Bcj2Reader::try_new(inputs, c.size)?));
        }
        let (Some(r), true) = (inputs.pop(), inputs.is_empty()) else {
            return Err(bad());
        };
        let prop = c.props.first().copied();
        Ok(match c.id[..] {
            [0] => r,
            [3, 1, 1] => Box::new(lzma(r, c.size, &c.props, m)?),
            [0x21] => Box::new(lzma2(r, prop.ok_or_else(bad)?, m)?),
            [3] => Box::new(DeltaReader::new(r, prop.unwrap_or(0) as usize + 1)),
            [4] | [3, 3, 1, 3] => Box::new(BcjReader::new_x86(r, 0)),
            [0xa] => Box::new(BcjReader::new_arm64(r, 0)),
            [4, 1, 8] => Box::new(flate2::read::DeflateDecoder::new(r)),
            _ => return Err(io::ErrorKind::Unsupported.into()),
        })
    }
}

/// Look at every file in the archive `a` starts with.
pub fn search(a: &Part, s: &mut Search) -> io::Result<()> {
    let start = a.read_at(0, 32)?;
    let number = |at: usize| {
        let b: [u8; 8] = start.get(at..at + 8)?.try_into().ok()?;
        Some(u64::from_le_bytes(b))
    };
    let (at, len) = number(12).zip(number(20)).ok_or_else(bad)?;
    if len > MAX_HEADER {
        return Err(bad());
    }
    let data = a.part(32, u64::MAX);
    let mut header = data.read_at(at, len as usize)?;
    // The header is mostly packed itself.
    for _ in 0..4 {
        if header.first() != Some(&0x17) {
            break;
        }
        let packed = streams(&mut Header(&header[1..]))?;
        let f = packed.folders.first().ok_or_else(bad)?;
        let mut next = vec![];
        s.metered(f.unpacked(&data, &packed.packed, &s.meter)?)
            .take(f.size()?.min(MAX_HEADER))
            .read_to_end(&mut next)?;
        header = next;
    }
    let mut h = Header(&header);
    h.expect(1)?;
    h.expect(4)?;
    let all = streams(&mut h)?;
    for f in &all.folders {
        if s.spent() {
            break;
        }
        // A way of packing that isn't read here: the next folder may have another.
        let Ok(r) = f.unpacked(&data, &all.packed, &s.meter) else {
            continue;
        };
        let mut r = s.metered(r);
        for len in &f.files {
            let mut file = (&mut r).take(*len);
            s.file(&mut file)?;
            io::copy(&mut file, &mut io::sink())?;
        }
    }
    Ok(())
}
