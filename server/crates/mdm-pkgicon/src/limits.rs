// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Reading a package in a process of its own, with limits that end it: running out of memory or of
//! stack, and a decoder that never ends, can't be caught inside a process. The server starts itself
//! again for one package ([`read_one`]), so a bad one costs an icon and nothing else.

use std::alloc::{GlobalAlloc, Layout, System};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::sync::atomic::{AtomicIsize, AtomicU64, Ordering::Relaxed};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

/// Memory of the process that reads: more than the limits inside add up to.
pub const MEMORY: usize = 768 << 20;
/// How long it may work, without waiting for storage, and in all. The search through an installer
/// stops long before and keeps what it found.
pub const WORK: Duration = Duration::from_secs(60);
pub const ALL: Duration = Duration::from_secs(900);
/// [`ALL`] for a package that gets `patience` times the usual time to work: storage gets less more.
pub fn all(patience: u32) -> Duration {
    ALL * patience.min(4)
}

/// The stack a package is read on.
pub const STACK: usize = 16 << 20;

/// How the process ends: 0 with the picture, or with nothing when there is none.
pub const DAMAGED: i32 = 2;
/// Storage failed: worth another try.
pub const IO: i32 = 3;
pub const TOO_LONG: i32 = 4;

static LIMIT: AtomicIsize = AtomicIsize::new(isize::MAX);
static USED: AtomicIsize = AtomicIsize::new(0);

/// The system's allocator, which refuses memory over a limit once [`Capped::limit`] set one. Until
/// then it costs one comparison.
pub struct Capped;

impl Capped {
    /// From now on no more than `bytes` in addition to what is in use.
    pub fn limit(bytes: usize) {
        USED.store(0, Relaxed);
        LIMIT.store(bytes.min(isize::MAX as usize - 1) as isize, Relaxed);
    }

    fn take(n: usize) -> bool {
        let limit = LIMIT.load(Relaxed);
        if limit == isize::MAX {
            return true;
        }
        // No allocation is larger than isize::MAX.
        let n = n as isize;
        let before = USED.fetch_add(n, Relaxed);
        if before.saturating_add(n) > limit {
            USED.fetch_sub(n, Relaxed);
            return false;
        }
        true
    }

    fn give(n: usize) {
        if LIMIT.load(Relaxed) != isize::MAX {
            USED.fetch_sub(n as isize, Relaxed);
        }
    }
}

// SAFETY: every call goes to the system's allocator with the arguments it came with; a refusal is the
// null pointer an allocator may always answer.
unsafe impl GlobalAlloc for Capped {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        if !Self::take(l.size()) {
            return std::ptr::null_mut();
        }
        let p = System.alloc(l);
        if p.is_null() {
            Self::give(l.size());
        }
        p
    }

    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        if !Self::take(l.size()) {
            return std::ptr::null_mut();
        }
        let p = System.alloc_zeroed(l);
        if p.is_null() {
            Self::give(l.size());
        }
        p
    }

    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        System.dealloc(p, l);
        Self::give(l.size());
    }

    unsafe fn realloc(&self, p: *mut u8, l: Layout, new: usize) -> *mut u8 {
        // Both may exist while one is copied into the other.
        if !Self::take(new) {
            return std::ptr::null_mut();
        }
        let q = System.realloc(p, l, new);
        Self::give(if q.is_null() { new } else { l.size() });
        q
    }
}

/// Milliseconds the process has waited for files, and since when it does now (0: it doesn't).
static WAITED: AtomicU64 = AtomicU64::new(0);
static SINCE: AtomicU64 = AtomicU64::new(0);

fn now() -> u64 {
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_millis() as u64 + 1
}

/// How long this process has worked, not counting what it waited for files.
fn worked() -> Duration {
    let (now, since) = (now(), SINCE.load(Relaxed));
    let waiting = if since == 0 {
        0
    } else {
        now.saturating_sub(since)
    };
    Duration::from_millis(now.saturating_sub(WAITED.load(Relaxed) + waiting))
}

/// A file whose waits are counted.
struct Waits<R>(R);

impl<R> Waits<R> {
    fn counted<T>(&mut self, f: impl FnOnce(&mut R) -> T) -> T {
        let start = now();
        SINCE.store(start, Relaxed);
        let t = f(&mut self.0);
        SINCE.store(0, Relaxed);
        WAITED.fetch_add(now().saturating_sub(start), Relaxed);
        t
    }
}

impl<R: Read> Read for Waits<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.counted(|r| r.read(buf))
    }
}

impl<R: Seek> Seek for Waits<R> {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        self.0.seek(to)
    }
}

/// Read the package at `path`, write its icon in every size ([`crate::pack`]) to the standard output
/// and end the process. It gets `memory` bytes and `patience` times the usual time. The program must
/// use [`Capped`] as its allocator.
pub fn read_one(path: std::ffi::OsString, memory: usize, patience: u32) -> ! {
    crate::inside::be_patient(patience);
    apart(memory, patience, move || {
        let sizes = std::fs::File::open(path)
            .map_err(crate::Error::from)
            .and_then(|f| crate::pictures_from(Waits(f)))?;
        Ok((!sizes.is_empty()).then(|| crate::pack(&sizes)))
    })
}

/// The same for a picture a device sent, from the standard input
/// ([`crate::raster::reported`]).
pub fn read_picture(max_px: u32, max_bytes: u64) -> ! {
    apart(MEMORY, 1, move || {
        let mut b = Vec::new();
        Waits(io::stdin().lock())
            .take(max_bytes + 1)
            .read_to_end(&mut b)?;
        if b.len() as u64 > max_bytes {
            return Err(crate::damaged("too large"));
        }
        Ok(crate::raster::reported(&b, max_px))
    })
}

/// Do `find` within the limits, write what it finds to the standard output and end the process.
fn apart(
    memory: usize,
    patience: u32,
    find: impl FnOnce() -> Result<Option<Vec<u8>>, crate::Error> + Send + 'static,
) -> ! {
    Capped::limit(memory);
    now();
    std::thread::spawn(move || loop {
        std::thread::sleep(Duration::from_millis(500));
        if worked() > WORK * patience || Duration::from_millis(now()) > all(patience) {
            std::process::exit(TOO_LONG);
        }
    });
    let read = move || -> i32 {
        match find() {
            Ok(png) => {
                let mut out = io::stdout().lock();
                let written = out.write_all(&png.unwrap_or_default());
                match written.and_then(|()| out.flush()) {
                    Ok(()) => 0,
                    Err(_) => IO,
                }
            }
            // The end of a file that is too short is the file's fault.
            Err(crate::Error::Io(e)) if e.kind() != io::ErrorKind::UnexpectedEof => IO,
            Err(_) => DAMAGED,
        }
    };
    let code = std::thread::Builder::new().stack_size(STACK).spawn(read);
    let code = code.map_or(IO, |t| t.join().unwrap_or(DAMAGED));
    std::process::exit(code)
}
