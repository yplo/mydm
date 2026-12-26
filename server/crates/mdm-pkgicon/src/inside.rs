// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! What is inside an installer: an EXE that installs an app carries it in an archive (NSIS, Inno
//! Setup, a 7-Zip, cabinet or zip archive, an MSI), which is found by its first bytes. The
//! installer's own icon is often the one of the tool that made it, so the program inside with the
//! most different icons gives the app's.

use crate::zipped::{Entry, Zip};
use crate::{inno, msi_icon, nsis, pe, raster, sevenz, Error};
use resvg::tiny_skia::Pixmap;
use std::cell::{Cell, RefCell};
use std::io::{self, BufReader, Cursor, Read, Seek, SeekFrom};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::rc::Rc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

/// How long a package is searched, and how much is unpacked of it (never kept). Waiting for the disk
/// counts only for the longer time: an app must not get another icon because storage is slow.
const MAX_TIME: Duration = Duration::from_secs(15);
const MAX_WAIT: Duration = Duration::from_secs(600);
const MAX_UNPACKED: u64 = 4 << 30;
/// Largest archive inside another one: it has to be held in memory.
const MAX_NESTED: u64 = 128 << 20;
const MAX_DEPTH: usize = 3;
/// Archives tried in one program, and files looked at in one archive.
const MAX_ARCHIVES: usize = 64;
const MAX_FILES: usize = 4000;
/// The start of a file that tells what it is; a program's headers are within it.
const HEAD: u64 = 64 << 10;
/// Memory one decoder may ask for, and all decoders and archives inside archives together: each can
/// ask for a lot, and they can be put into each other.
pub const MAX_MEMORY: u32 = 130 << 20;
const MAX_HELD: u64 = 320 << 20;

/// How many times longer than usual a package may take.
static PATIENCE: AtomicU32 = AtomicU32::new(1);

/// Search longer and unpack more from now on: for a large package that is read while the server has
/// nothing else to do.
pub fn be_patient(times: u32) {
    PATIENCE.store(times.max(1), Ordering::Relaxed);
}

pub fn patience() -> u32 {
    PATIENCE.load(Ordering::Relaxed)
}

thread_local! {
    /// How long this thread has waited for files so far.
    static WAITED: Cell<Duration> = const { Cell::new(Duration::ZERO) };
}

pub trait Source: Read + Seek {}
impl<T: Read + Seek> Source for T {}

/// A part of a file, read on its own. Archives are read through it, so that nothing they say leads
/// outside, and several parts can be read side by side.
#[derive(Clone)]
pub struct Part<'a> {
    file: Rc<RefCell<dyn Source + 'a>>,
    start: u64,
    end: u64,
    at: u64,
}

impl<'a> Part<'a> {
    pub fn whole(mut r: impl Source + 'a) -> io::Result<Self> {
        let end = r.seek(SeekFrom::End(0))?;
        Ok(Part {
            file: Rc::new(RefCell::new(r)),
            start: 0,
            end,
            at: 0,
        })
    }

    /// `len` bytes from `at` on, or what there is of them.
    pub fn part(&self, at: u64, len: u64) -> Self {
        let start = self.start.saturating_add(at).min(self.end);
        Part {
            file: self.file.clone(),
            start,
            end: start.saturating_add(len).min(self.end),
            at: start,
        }
    }

    pub fn len(&self) -> u64 {
        self.end - self.start
    }

    pub fn read_at(&self, at: u64, len: usize) -> io::Result<Vec<u8>> {
        let mut out = Vec::new();
        self.part(at, len as u64).read_to_end(&mut out)?;
        Ok(out)
    }
}

impl Read for Part<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.end.saturating_sub(self.at).min(buf.len() as u64) as usize;
        if n == 0 {
            return Ok(0);
        }
        let start = Instant::now();
        let mut f = self.file.borrow_mut();
        f.seek(SeekFrom::Start(self.at))?;
        let n = f.read(&mut buf[..n])?;
        self.at += n as u64;
        WAITED.set(WAITED.get() + start.elapsed());
        Ok(n)
    }
}

impl Seek for Part<'_> {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        let at = match to {
            SeekFrom::Start(n) => self.start.checked_add(n),
            SeekFrom::End(n) => self.end.checked_add_signed(n),
            SeekFrom::Current(n) => self.at.checked_add_signed(n),
        };
        self.at = at
            .filter(|a| *a >= self.start)
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
        Ok(self.at - self.start)
    }
}

pub struct Meter {
    start: Instant,
    waited: Duration,
    left: Cell<u64>,
    /// Memory that may still be asked for.
    memory: Cell<u64>,
}

/// Memory set aside for a decoder or an archive, given back with it.
pub struct Held {
    meter: Rc<Meter>,
    bytes: u64,
}

impl Held {
    pub fn new(meter: &Rc<Meter>, bytes: u64) -> io::Result<Self> {
        let left = meter.memory.get().checked_sub(bytes);
        meter.memory.set(left.ok_or(io::ErrorKind::OutOfMemory)?);
        Ok(Held {
            meter: meter.clone(),
            bytes,
        })
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        self.meter.memory.set(self.meter.memory.get() + self.bytes);
    }
}

/// A decoder with the memory it was given.
pub struct Holding<R> {
    pub r: R,
    pub _held: Held,
}

impl<R: Read> Read for Holding<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.r.read(buf)
    }
}

impl Meter {
    fn spent(&self) -> bool {
        let all = self.start.elapsed();
        let waited = WAITED.get().saturating_sub(self.waited);
        self.left.get() == 0
            || all > MAX_WAIT * patience().min(4)
            || all.saturating_sub(waited) > MAX_TIME * patience()
    }
}

/// Unpacked data, which ends in an error when the search has taken too long or too much.
pub struct Metered<R> {
    r: R,
    meter: Rc<Meter>,
}

impl<R: Read> Read for Metered<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.meter.spent() {
            return Err(io::Error::other("enough searched"));
        }
        let n = self.r.read(buf)?;
        let left = self.meter.left.get().saturating_sub(n as u64);
        self.meter.left.set(left);
        Ok(n)
    }
}

pub struct Search {
    pub meter: Rc<Meter>,
    depth: usize,
    /// The icon found so far in its sizes, and how many the program it is from has.
    best: Option<(usize, Vec<Pixmap>)>,
    /// What an MSI inside lists itself with, for when no program has an icon.
    listed: Vec<Pixmap>,
}

impl Search {
    pub fn new() -> Self {
        Search {
            meter: Rc::new(Meter {
                start: Instant::now(),
                waited: WAITED.get(),
                left: Cell::new(MAX_UNPACKED * patience() as u64),
                memory: Cell::new(MAX_HELD),
            }),
            depth: 0,
            best: None,
            listed: vec![],
        }
    }

    pub fn found(self) -> Vec<Pixmap> {
        self.best.map_or(self.listed, |b| b.1)
    }

    pub fn spent(&self) -> bool {
        self.meter.spent()
    }

    pub fn metered<R: Read>(&self, r: R) -> Metered<R> {
        Metered {
            r,
            meter: self.meter.clone(),
        }
    }

    pub fn list(&mut self, icon: Vec<Pixmap>) {
        if self.listed.is_empty() {
            self.listed = icon;
        }
    }

    /// Look at a file inside: a program is compared with the best so far, an archive searched. What
    /// is left of `r` afterwards is for the caller to skip.
    pub fn file(&mut self, r: &mut dyn Read) -> io::Result<()> {
        let mut head = Vec::new();
        r.take(HEAD).read_to_end(&mut head)?;
        if head.starts_with(b"MZ") {
            let Some(h) = pe::head(&head).filter(|h| !h.library) else {
                return Ok(());
            };
            if let Some((ico, icons)) = pe::from_stream(&h, &head, r)? {
                // With as many icons, the likelier program came first.
                if self.best.as_ref().is_none_or(|b| icons > b.0) {
                    let sizes = raster::ico_sizes(&ico);
                    if !sizes.is_empty() {
                        self.best = Some((icons, sizes));
                    }
                }
            }
        } else if kind(&head).is_some() && self.depth < MAX_DEPTH {
            // One that is too large or can't be read is no reason to leave the others.
            if let Ok((whole, _held)) = self.rest(head, r) {
                let _ = self.archive(&Part::whole(Cursor::new(whole))?);
            }
        }
        Ok(())
    }

    /// The whole archive whose start is `b`, and the memory it was given.
    fn rest(&self, mut b: Vec<u8>, r: &mut dyn Read) -> io::Result<(Vec<u8>, Vec<Held>)> {
        let mut held = vec![Held::new(&self.meter, b.capacity() as u64)?];
        let mut r = r.take(MAX_NESTED + 1 - b.len() as u64);
        loop {
            let more = b.len().max(1 << 20);
            held.push(Held::new(&self.meter, more as u64)?);
            b.reserve_exact(more);
            if (&mut r).take(more as u64).read_to_end(&mut b)? < more {
                break;
            }
        }
        if b.len() as u64 > MAX_NESTED {
            return Err(io::ErrorKind::OutOfMemory.into());
        }
        Ok((b, held))
    }

    /// Search the archive at the start of `a`.
    fn archive(&mut self, a: &Part) -> io::Result<()> {
        let kind = kind(&a.read_at(0, 8)?);
        self.depth += 1;
        let r = guarded(|| match kind {
            Some(Kind::Msi) => msi_icon::search(BufReader::new(a.clone()), self),
            Some(Kind::Cab) => self.cabinet(a),
            Some(Kind::Zip) => self.zip(a),
            Some(Kind::SevenZip) => sevenz::search(a, self),
            None => Ok(()),
        });
        self.depth -= 1;
        r
    }

    fn cabinet(&mut self, a: &Part) -> io::Result<()> {
        let mut cab = cab::Cabinet::new(BufReader::new(a.clone()))?;
        let names: Vec<String> = cab
            .folder_entries()
            .flat_map(|f| f.file_entries())
            .map(|f| f.name().to_string())
            .filter(|n| worth_reading(n))
            .take(MAX_FILES)
            .collect();
        for n in names {
            if self.spent() {
                break;
            }
            let mut r = self.metered(cab.read_file(&n)?);
            self.file(&mut r)?;
        }
        Ok(())
    }

    fn zip(&mut self, a: &Part) -> io::Result<()> {
        let zip = Zip::open(a)?;
        let files = zip.entries.iter();
        let files: Vec<Entry> = files
            .filter(|e| worth_reading(zip.name(e)))
            .take(MAX_FILES)
            .copied()
            .collect();
        for e in files {
            if self.spent() {
                break;
            }
            // Encrypted, or packed in a way that isn't read here: the next one.
            let Ok(f) = zip.read(&e) else { continue };
            let mut r = self.metered(f);
            self.file(&mut r)?;
        }
        Ok(())
    }

    /// Find the archives in an installer and search them.
    fn installer(&mut self, file: &Part) -> io::Result<()> {
        const WINDOW: usize = 1 << 20;
        const LONGEST: usize = 16;
        let (mut at, mut tried, mut zips) = (0, 0, 0);
        while at < file.end && tried < MAX_ARCHIVES && !self.spent() {
            let b = file.read_at(at, WINDOW + LONGEST)?;
            let mut next = at + WINDOW as u64;
            for i in 0..b.len().min(WINDOW) {
                if !matches!(b[i], b'M' | b'P' | b'7' | b'z' | 0xD0 | 0xEF) {
                    continue;
                }
                let (here, rest) = (at + i as u64, &b[i..]);
                let mut skip = None;
                if rest.starts_with(nsis::MAGIC) && here >= 4 {
                    tried += 1;
                    let a = file.part(here - 4, u64::MAX);
                    skip = guarded(|| nsis::search(&a, self)).ok().flatten();
                } else if rest.starts_with(inno::MAGIC) {
                    tried += 1;
                    let _ = guarded(|| inno::search(&file.part(here, u64::MAX), self));
                } else if let Some(k) = kind(rest) {
                    // Every file in a zip archive starts like one.
                    zips += usize::from(k == Kind::Zip);
                    if k == Kind::Zip && zips > 2 {
                        continue;
                    }
                    tried += 1;
                    let a = file.part(here, u64::MAX);
                    if self.archive(&a).is_ok() {
                        skip = length(k, &a.read_at(0, 32)?);
                    }
                }
                if let Some(n) = skip {
                    next = here.saturating_add(n.max(8));
                    break;
                }
                if tried >= MAX_ARCHIVES || self.spent() {
                    break;
                }
            }
            at = next;
        }
        Ok(())
    }
}

/// The libraries stop in places on damaged data.
pub fn guarded<T>(f: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or_else(|_| Err(io::Error::other("damaged archive")))
}

/// By its name a program or an archive, or a name that doesn't say (WiX numbers its files).
fn worth_reading(name: &str) -> bool {
    let name = name.rsplit(['/', '\\']).next().unwrap_or(name);
    match name.rsplit_once('.') {
        Some((n, ext)) => {
            ["exe", "msi", "cab", "7z", "zip", "nupkg"]
                .iter()
                .any(|e| ext.eq_ignore_ascii_case(e))
                && !n.to_ascii_lowercase().contains("unins")
        }
        None => !name.is_empty(),
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Msi,
    Cab,
    Zip,
    SevenZip,
}

fn kind(b: &[u8]) -> Option<Kind> {
    if b.starts_with(&crate::MSI) {
        Some(Kind::Msi)
    } else if b.starts_with(b"MSCF\0\0\0\0") {
        Some(Kind::Cab)
    } else if b.starts_with(b"PK\x03\x04") {
        Some(Kind::Zip)
    } else if b.starts_with(b"7z\xbc\xaf\x27\x1c") {
        Some(Kind::SevenZip)
    } else {
        None
    }
}

/// How long an archive says it is.
fn length(k: Kind, b: &[u8]) -> Option<u64> {
    let number = |at: usize| Some(u64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?));
    match k {
        Kind::Cab => Some(number(8)? & 0xffff_ffff),
        Kind::SevenZip => number(12)?.checked_add(number(20)?)?.checked_add(32),
        _ => None,
    }
}

/// The icon of a program: of the app in it when it is an installer, else its own.
pub fn exe<'a>(r: impl Source + 'a) -> Result<Vec<Pixmap>, Error> {
    let file = Part::whole(r)?;
    let own = pe::icon(&mut file.clone())?.map(|ico| raster::ico_sizes(&ico));
    let mut s = Search::new();
    s.installer(&file)?;
    let found = s.found();
    Ok(if found.is_empty() {
        own.unwrap_or_default()
    } else {
        found
    })
}
