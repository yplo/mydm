// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The icon of a .deb or .rpm: the one its first visible desktop file names. The files are read as
//! a stream, keeping only desktop files and the pictures that could be meant.

use crate::{damaged, raster, Error};
use resvg::tiny_skia::Pixmap;
use std::collections::BTreeMap;
use std::io::{Read, Seek, SeekFrom};

/// Where reading stops: more than this unpacked is no longer worth the time.
const MAX_UNPACKED: u64 = 2 << 30;
const MAX_DESKTOP: u64 = 256 << 10;
const MAX_PICTURE: u64 = 1 << 20;
/// All kept files together.
const MAX_KEPT: u64 = 48 << 20;
/// More than any package has.
const MAX_DESKTOPS: usize = 200;
/// Largest dictionary an .xz may ask for, in KiB.
const XZ_MEMORY: u32 = 128 << 10;

#[derive(Default)]
struct Kept {
    /// In package order.
    desktop: Vec<String>,
    pictures: BTreeMap<String, Vec<u8>>,
    bytes: u64,
}

impl Kept {
    /// Keep a file if it could matter. `path` as the package writes it.
    fn offer(&mut self, path: &str, size: u64, r: &mut dyn Read) -> std::io::Result<()> {
        let path = path.trim_start_matches('.').trim_start_matches('/');
        let desktop = path.starts_with("usr/share/applications/") && path.ends_with(".desktop");
        let picture = [".png", ".svg", ".xpm"].iter().any(|e| path.ends_with(e))
            && (path.starts_with("usr/share/pixmaps/")
                || path.starts_with("opt/")
                || (path.starts_with("usr/share/icons/hicolor/") && path.contains("/apps/")));
        let limit = if desktop { MAX_DESKTOP } else { MAX_PICTURE };
        if !(desktop || picture) || size > limit || self.bytes + size > MAX_KEPT {
            return Ok(());
        }
        let mut b = Vec::new();
        r.take(size).read_to_end(&mut b)?;
        // The path counts too, so many empty files can't fill the memory.
        self.bytes += (b.len() + path.len()) as u64;
        if desktop && self.desktop.len() < MAX_DESKTOPS {
            self.desktop.push(String::from_utf8_lossy(&b).into_owned());
        } else if picture {
            self.pictures.insert(path.to_string(), b);
        }
        Ok(())
    }

    fn icon(&self) -> Vec<Pixmap> {
        self.desktop
            .iter()
            .filter_map(|d| named_icon(d))
            .map(|name| self.find(&name))
            .find(|sizes| !sizes.is_empty())
            .unwrap_or_default()
    }

    /// The sizes of an icon, the best first.
    fn find(&self, name: &str) -> Vec<Pixmap> {
        let read = |p: &str, b: &[u8]| {
            if p.ends_with(".svg") {
                raster::svg(b)
            } else {
                raster::picture(b).map(raster::shrunk)
            }
        };
        if let Some(path) = name.strip_prefix('/') {
            let b = self.pictures.get(path);
            return b.and_then(|b| read(path, b)).into_iter().collect();
        }
        // Names may carry an extension although they shouldn't.
        let stem = name
            .strip_suffix(".png")
            .or_else(|| name.strip_suffix(".svg"))
            .or_else(|| name.strip_suffix(".xpm"))
            .unwrap_or(name);
        let mut found: Vec<(u32, &String)> = self
            .pictures
            .keys()
            .filter(|p| !p.starts_with("opt/"))
            .filter_map(|p| {
                let file = p.rsplit('/').next()?;
                (file.rsplit_once('.')?.0 == stem).then(|| (worth(p), p))
            })
            .collect();
        found.sort_by_key(|f| std::cmp::Reverse(f.0));
        found
            .into_iter()
            .filter_map(|(_, p)| read(p, &self.pictures[p]))
            .take(raster::MAX_SIZES)
            .collect()
    }
}

/// How good a picture is, by the folder it is in: an SVG can be drawn in any size, so only a PNG of
/// the largest size beats it.
fn worth(path: &str) -> u32 {
    if path.ends_with(".svg") {
        return raster::OUT_PX - 1;
    }
    path.strip_prefix("usr/share/icons/hicolor/")
        .and_then(|p| p.split(['x', '/']).next())
        .and_then(|n| n.parse::<u32>().ok())
        .filter(|n| *n <= raster::MAX_PX)
        // XPMs beside the theme are for old menus, 32 pixels at most.
        .unwrap_or(if path.ends_with(".xpm") { 31 } else { 40 })
}

/// The icon a desktop file names, unless it is hidden from menus.
fn named_icon(file: &str) -> Option<String> {
    let mut icon = None;
    let lines = file
        .lines()
        .map(str::trim)
        .skip_while(|l| *l != "[Desktop Entry]")
        .skip(1)
        .take_while(|l| !l.starts_with('['));
    for l in lines {
        let Some((k, v)) = l.split_once('=') else {
            continue;
        };
        match (k.trim(), v.trim()) {
            ("NoDisplay" | "Hidden", v) if v.eq_ignore_ascii_case("true") => return None,
            ("Icon", v) if !v.is_empty() => icon = Some(v.to_string()),
            _ => {}
        }
    }
    icon
}

/// Unpack a stream by its first bytes. `None`: a compression that isn't read.
fn unpack<'a, R: Read + 'a>(mut r: R) -> Result<Option<Box<dyn Read + 'a>>, Error> {
    let mut head = Vec::new();
    r.by_ref().take(6).read_to_end(&mut head)?;
    let text = head.iter().all(|b| b.is_ascii() && *b != 0);
    let start = head.clone();
    let all = std::io::Cursor::new(head).chain(r);
    let plain: Box<dyn Read + 'a> = if start.starts_with(&[0x1f, 0x8b]) {
        Box::new(flate2::read::MultiGzDecoder::new(all))
    } else if start.starts_with(&[0xfd, b'7', b'z', b'X', b'Z', 0]) {
        Box::new(lzma_rust2::XzReader::new_mem_limit(all, true, XZ_MEMORY))
    } else if start.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        Box::new(ruzstd::decoding::StreamingDecoder::new(all).map_err(damaged)?)
    } else if text && !start.starts_with(b"BZh") {
        // An unpacked cpio or tar archive starts with text.
        Box::new(all)
    } else {
        return Ok(None);
    };
    Ok(Some(Box::new(
        plain.take(MAX_UNPACKED * crate::inside::patience() as u64),
    )))
}

pub fn deb<R: Read + Seek>(mut r: R) -> Result<Vec<Pixmap>, Error> {
    let mut at = 8u64;
    loop {
        r.seek(SeekFrom::Start(at))?;
        let mut h = [0u8; 60];
        if r.read_exact(&mut h).is_err() {
            return Ok(vec![]);
        }
        let size: u64 = String::from_utf8_lossy(&h[48..58])
            .trim()
            .parse()
            .map_err(|_| damaged("bad member size"))?;
        if h.starts_with(b"data.tar") {
            let mut kept = Kept::default();
            if let Some(files) = unpack(std::io::BufReader::new(r.take(size)))? {
                // A damaged or overlong archive still gives what came before.
                let _ = tar_files(files, &mut kept);
            }
            return Ok(kept.icon());
        }
        at += 60 + size + (size & 1);
    }
}

/// Longest name that is read; also the limit for the records that carry long names.
const MAX_NAME: u64 = 16 << 10;

fn tar_files(files: Box<dyn Read + '_>, kept: &mut Kept) -> std::io::Result<()> {
    // Entries as they are: the library would read a long name of any size into memory.
    let mut long: Option<Vec<u8>> = None;
    for e in tar::Archive::new(files).entries()?.raw(true) {
        let mut e = e?;
        let kind = e.header().entry_type();
        if kind.is_gnu_longname() || kind.is_pax_local_extensions() {
            let mut b = Vec::new();
            e.by_ref().take(MAX_NAME).read_to_end(&mut b)?;
            long = if kind.is_gnu_longname() {
                b.truncate(b.iter().position(|c| *c == 0).unwrap_or(b.len()));
                Some(b)
            } else {
                pax_path(&b).or(long)
            };
            continue;
        }
        let own = long.take();
        if kind.is_file() {
            let path = own.unwrap_or_else(|| e.header().path_bytes().into_owned());
            let path = String::from_utf8_lossy(&path).replace('\\', "/");
            let size = e.size();
            kept.offer(&path, size, &mut e)?;
        }
    }
    Ok(())
}

/// `path` out of a record such as `24 path=usr/share/x.png`.
fn pax_path(b: &[u8]) -> Option<Vec<u8>> {
    b.split(|c| *c == b'\n').find_map(|l| {
        let at = l.iter().position(|c| *c == b' ')?;
        Some(l[at + 1..].strip_prefix(b"path=")?.to_vec())
    })
}

pub fn rpm<R: Read + Seek>(mut r: R) -> Result<Vec<Pixmap>, Error> {
    // The lead (96 bytes), the signature header padded to 8 bytes, the header, then the files.
    let mut at = 96u64;
    for pad in [true, false] {
        r.seek(SeekFrom::Start(at))?;
        let mut h = [0u8; 16];
        r.read_exact(&mut h)?;
        if h[..3] != [0x8E, 0xAD, 0xE8] {
            return Err(damaged("no header"));
        }
        let n = |i: usize| u32::from_be_bytes([h[i], h[i + 1], h[i + 2], h[i + 3]]) as u64;
        at += 16 + n(8) * 16 + n(12);
        if pad {
            at = at.div_ceil(8) * 8;
        }
    }
    r.seek(SeekFrom::Start(at))?;
    let mut kept = Kept::default();
    if let Some(files) = unpack(std::io::BufReader::new(r))? {
        let _ = cpio_files(files, &mut kept);
    }
    Ok(kept.icon())
}

fn cpio_files(mut r: Box<dyn Read + '_>, kept: &mut Kept) -> std::io::Result<()> {
    let bad = || std::io::Error::new(std::io::ErrorKind::InvalidData, "bad cpio header");
    fn skip(r: &mut dyn Read, n: u64) -> std::io::Result<u64> {
        std::io::copy(&mut r.take(n), &mut std::io::sink())
    }
    loop {
        let mut h = [0u8; 110];
        r.read_exact(&mut h)?;
        if !h.starts_with(b"070701") && !h.starts_with(b"070702") {
            return Err(bad());
        }
        let n = |i: usize| -> std::io::Result<u64> {
            let s = std::str::from_utf8(&h[6 + i * 8..14 + i * 8]).map_err(|_| bad())?;
            u64::from_str_radix(s, 16).map_err(|_| bad())
        };
        let (mode, size, name_len) = (n(1)?, n(6)?, n(11)?);
        if name_len > 4096 {
            return Err(bad());
        }
        let mut name = Vec::new();
        r.by_ref().take(name_len).read_to_end(&mut name)?;
        skip(&mut r, (4 - (110 + name_len) % 4) % 4)?;
        let name = String::from_utf8_lossy(&name)
            .trim_end_matches('\0')
            .to_string();
        if name == "TRAILER!!!" {
            return Ok(());
        }
        let mut file = r.by_ref().take(size);
        if mode & 0o170000 == 0o100000 {
            kept.offer(&name, size, &mut file)?;
        }
        std::io::copy(&mut file, &mut std::io::sink())?;
        skip(&mut r, (4 - size % 4) % 4)?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn desktop_files_name_their_icon() {
        let d = "# c\n[Desktop Entry]\nName=A\nIcon=org.example.A\n[Desktop Action x]\nIcon=b\n";
        assert_eq!(named_icon(d).as_deref(), Some("org.example.A"));
        assert_eq!(
            named_icon("[Desktop Entry]\nIcon=a\nNoDisplay=true\n"),
            None
        );
        assert_eq!(named_icon("Icon=a\n"), None);
    }

    #[test]
    fn an_xpm_is_used_when_there_is_nothing_better() {
        let row = "\"................................\",\n".repeat(32);
        let xpm =
            format!("/* XPM */\nstatic char *a[] = {{\n\"32 32 1 1\",\n\". c #00A040\",\n{row}}};");
        let mut kept = Kept::default();
        let offer = |kept: &mut Kept, path: &str, b: &[u8]| {
            kept.offer(path, b.len() as u64, &mut &b[..]).unwrap();
        };
        offer(
            &mut kept,
            "./usr/share/applications/a.desktop",
            b"[Desktop Entry]\nIcon=a\n",
        );
        offer(&mut kept, "./usr/share/pixmaps/a.xpm", xpm.as_bytes());
        let found = kept.icon();
        assert_eq!(found.len(), 1);
        let c = found[0].pixel(5, 5).unwrap();
        assert_eq!((c.red(), c.green(), c.blue()), (0, 160, 64));
        // A picture of the icon theme goes first.
        let png = Pixmap::new(48, 48).unwrap().encode_png().unwrap();
        offer(
            &mut kept,
            "./usr/share/icons/hicolor/48x48/apps/a.png",
            &png,
        );
        assert_eq!(kept.icon()[0].width(), 48);
    }

    #[test]
    fn the_largest_picture_is_worth_most() {
        let w = |s: &str| worth(&format!("usr/share/icons/hicolor/{s}"));
        assert!(w("512x512/apps/a.png") > w("scalable/apps/a.svg"));
        assert!(w("scalable/apps/a.svg") > w("256x256/apps/a.png"));
        assert!(w("64x64/apps/a.png") > worth("usr/share/pixmaps/a.png"));
    }
}
