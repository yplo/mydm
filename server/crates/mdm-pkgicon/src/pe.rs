// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The first icon group of a Windows program, put together as an `.ico` file, and how many different
//! icons the program has.

use crate::Error;
use std::collections::HashSet;
use std::io::{Read, Seek, SeekFrom};

/// Largest resource section that is read.
const MAX_RSRC: u64 = 128 << 20;
/// Largest single image, and all images of an icon together.
const MAX_IMAGE: usize = 4 << 20;
const MAX_ICON: usize = 32 << 20;
/// Icons that are told apart in one program.
const MAX_GROUPS: usize = 500;
const RT_ICON: u32 = 3;
const RT_GROUP_ICON: u32 = 14;

fn u16_at(b: &[u8], i: usize) -> Option<usize> {
    Some(u16::from_le_bytes(b.get(i..i.checked_add(2)?)?.try_into().ok()?) as usize)
}

fn u32_at(b: &[u8], i: usize) -> Option<usize> {
    Some(u32::from_le_bytes(b.get(i..i.checked_add(4)?)?.try_into().ok()?) as usize)
}

fn read_at<R: Read + Seek>(r: &mut R, at: u64, len: u64) -> std::io::Result<Vec<u8>> {
    r.seek(SeekFrom::Start(at))?;
    let mut out = Vec::new();
    r.take(len).read_to_end(&mut out)?;
    Ok(out)
}

/// The resource section and the address it is loaded at.
struct Resources {
    b: Vec<u8>,
    base: usize,
    /// Where the resource directory starts in `b`.
    root: usize,
}

impl Resources {
    /// (id or 0 for a name, offset, is a directory) of each entry of the directory at `at`.
    fn entries(&self, at: usize) -> Vec<(u32, usize, bool)> {
        let dir = self.root + at;
        let count = u16_at(&self.b, dir + 12).unwrap_or(0) + u16_at(&self.b, dir + 14).unwrap_or(0);
        (0..count.min(4096))
            .map_while(|i| {
                let id = u32_at(&self.b, dir + 16 + i * 8)? as u32;
                let to = u32_at(&self.b, dir + 20 + i * 8)?;
                Some((
                    if id >> 31 == 1 { 0 } else { id },
                    to & 0x7fff_ffff,
                    to >> 31 == 1,
                ))
            })
            .collect()
    }

    /// The data below an entry, in the first language it is there in.
    fn data(&self, mut at: usize, mut dir: bool) -> Option<&[u8]> {
        for _ in 0..3 {
            if !dir {
                break;
            }
            (_, at, dir) = *self.entries(at).first()?;
        }
        let e = self.root + at;
        let start = u32_at(&self.b, e)?.checked_sub(self.base)?;
        self.b
            .get(start..start.checked_add(u32_at(&self.b, e + 4)?)?)
    }

    fn of_type(&self, ty: u32) -> Vec<(u32, usize, bool)> {
        self.entries(0)
            .into_iter()
            .find(|e| e.0 == ty && e.2)
            .map(|e| self.entries(e.1))
            .unwrap_or_default()
    }
}

/// Where the resource section is: (file offset, length, loaded at, directory within it).
fn section(h: &[u8]) -> Option<(u64, u64, usize, usize)> {
    if !h.starts_with(b"PE\0\0") {
        return None;
    }
    let opt = 24;
    let dirs = opt + if u16_at(h, opt)? == 0x20b { 112 } else { 96 };
    let rva = u32_at(h, dirs + 2 * 8)?;
    if rva == 0 {
        return None;
    }
    let table = opt + u16_at(h, 20)?;
    (0..u16_at(h, 6)?.min(96)).find_map(|i| {
        let s = table + i * 40;
        let (size, base) = (u32_at(h, s + 8)?, u32_at(h, s + 12)?);
        let (raw, at) = (u32_at(h, s + 16)?, u32_at(h, s + 20)?);
        let root = rva.checked_sub(base).unwrap_or(usize::MAX);
        (root < size.max(raw)).then_some((at as u64, raw as u64, base, root))
    })
}

/// What a file's start says about the program in it.
pub struct Head {
    section: Option<(u64, u64, usize, usize)>,
    /// A DLL, which is never the app itself.
    pub library: bool,
    /// Where its last section, or its signature after them, ends.
    pub size: u64,
}

pub fn head(b: &[u8]) -> Option<Head> {
    let h = b.get(u32_at(b, 0x3c)?..)?;
    if !b.starts_with(b"MZ") || !h.starts_with(b"PE\0\0") {
        return None;
    }
    let opt = 24;
    let dirs = opt + if u16_at(h, opt)? == 0x20b { 112 } else { 96 };
    let table = opt + u16_at(h, 20)?;
    let sum = |at: usize| Some(u32_at(h, at)? as u64 + u32_at(h, at + 4)? as u64);
    let sections = (0..u16_at(h, 6)?.min(96)).filter_map(|i| sum(table + i * 40 + 16));
    Some(Head {
        section: section(h),
        library: u16_at(h, 22)? & 0x2000 != 0,
        size: sections.max()?.max(sum(dirs + 4 * 8)?),
    })
}

/// The first icon group of a program that can only be read forwards, and how many different icons
/// it holds: the main program of a package usually has more (its toolbar, its file types) than the
/// tools beside it. `start` is what was already read.
pub fn from_stream(
    h: &Head,
    start: &[u8],
    rest: &mut dyn Read,
) -> std::io::Result<Option<(Vec<u8>, usize)>> {
    let Some((at, len, base, root)) = h.section.filter(|s| s.1 <= MAX_RSRC) else {
        return Ok(None);
    };
    let mut r = start.chain(rest);
    std::io::copy(&mut (&mut r).take(at), &mut std::io::sink())?;
    let mut b = Vec::new();
    r.take(len).read_to_end(&mut b)?;
    Ok(icon_and_count(&Resources { b, base, root }))
}

fn resources<R: Read + Seek>(r: &mut R) -> std::io::Result<Option<Resources>> {
    let head = read_at(r, 0, 64)?;
    let Some(pe) = u32_at(&head, 0x3c) else {
        return Ok(None);
    };
    let h = read_at(r, pe as u64, 64 << 10)?;
    match section(&h) {
        Some((at, len, base, root)) if len <= MAX_RSRC => Ok(Some(Resources {
            b: read_at(r, at, len)?,
            base,
            root,
        })),
        _ => Ok(None),
    }
}

/// The first icon group as an `.ico` file, its images from few to many colours.
pub fn icon<R: Read + Seek>(r: &mut R) -> Result<Option<Vec<u8>>, Error> {
    Ok(resources(r)?.as_ref().and_then(group))
}

fn icon_and_count(res: &Resources) -> Option<(Vec<u8>, usize)> {
    let ico = group(res)?;
    let icons = res.of_type(RT_ICON);
    // An icon is its set of pictures, whatever they are numbered.
    let different: HashSet<Vec<&[u8]>> = res
        .of_type(RT_GROUP_ICON)
        .into_iter()
        .take(MAX_GROUPS)
        .filter_map(|(_, at, dir)| {
            let g = res.data(at, dir)?;
            let pictures: Vec<&[u8]> = (0..u16_at(g, 4)?.min(64))
                .filter_map(|i| {
                    let id = u16_at(g, 18 + i * 14)? as u32;
                    let (_, at, dir) = *icons.iter().find(|x| x.0 == id)?;
                    // The start tells them apart, and a small file can't ask for much reading.
                    res.data(at, dir).map(|d| &d[..d.len().min(4096)])
                })
                .collect();
            (!pictures.is_empty()).then_some(pictures)
        })
        .collect();
    Some((ico, different.len()))
}

fn group(res: &Resources) -> Option<Vec<u8>> {
    let (_, at, dir) = *res.of_type(RT_GROUP_ICON).first()?;
    let g = res.data(at, dir)?;
    let icons = res.of_type(RT_ICON);
    let mut images: Vec<(usize, &[u8], &[u8])> = (0..u16_at(g, 4)?.min(64))
        .filter_map(|i| {
            let e = g.get(6 + i * 14..20 + i * 14)?;
            let id = u16_at(e, 12)? as u32;
            let (_, at, dir) = *icons.iter().find(|x| x.0 == id)?;
            Some((u16_at(e, 6)?, e, res.data(at, dir)?))
        })
        .filter(|i| i.2.len() <= MAX_IMAGE)
        .collect();
    // Several entries may name the same bytes, so a small file could ask for a large icon.
    if images.iter().map(|i| i.2.len()).sum::<usize>() > MAX_ICON {
        return None;
    }
    if images.is_empty() {
        return None;
    }
    images.sort_by_key(|i| i.0);
    let mut out = vec![0, 0, 1, 0];
    out.extend((images.len() as u16).to_le_bytes());
    let mut at = 6 + 16 * images.len();
    for (_, e, data) in &images {
        out.extend(&e[..8]);
        out.extend((data.len() as u32).to_le_bytes());
        out.extend((at as u32).to_le_bytes());
        at += data.len();
    }
    for (_, _, data) in &images {
        out.extend(*data);
    }
    Some(out)
}
