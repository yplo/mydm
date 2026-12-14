// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Decoy files of ransomware protection (docs/design/ransomware-protection.md, "Decoy files";
//! security path: the agent, with full rights, writes into folders people control).
//!
//! Names, contents, sizes and dates are random, different on every device and in every folder, and
//! nothing in a file says what it is: a program that knows MyDM must not be able to tell decoys
//! from real files. So only the agent's own list ([`Decoy`]) says which files are decoys. It lies
//! in the state folder, and a file is put on it before it is made, so none is ever forgotten.
//!
//! People can put a link where the agent expects their folder. So every step opens what is there
//! without following links, files are only ever created new, and only files whose content is
//! still the agent's own are removed.

use crate::sys::Sys;
use rand::seq::SliceRandom;
use rand::Rng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

/// A file the agent made.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Decoy {
    pub path: PathBuf,
    /// Of its content: what was changed since is never removed.
    pub sha256: String,
    /// It lies in a folder the agent made, not among people's files.
    #[serde(default)]
    pub folder: bool,
}

impl Decoy {
    /// The folder it guards.
    fn guards(&self) -> Option<&Path> {
        let up = self.path.parent()?;
        if self.folder {
            up.parent()
        } else {
            Some(up)
        }
    }
}

/// A person's home folder, or a shared folder that is watched as well.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Home {
    pub dir: PathBuf,
    /// Linux: who the decoys belong to. In a shared folder they get its owner and rights instead,
    /// or a program that runs as somebody else could never touch them.
    pub uid: u32,
    pub gid: u32,
    pub shared: bool,
}

/// The folders below a home that people keep files in, and that a program may start with.
const BELOW: &[&str] = &[
    "",
    "Desktop",
    "Documents",
    "Downloads",
    "Music",
    "Pictures",
    "Videos",
];

/// Names start with one of these, so they sort to the front.
const LEADS: &[&str] = &[
    "0", "00", "000", "01", "001", "0001", "1", "10", "(1)", "#", "#1", "+",
];
const SUBJECTS: &[&str] = &[
    "accounts",
    "agreement",
    "bank",
    "budget",
    "clients",
    "contract",
    "copy",
    "customers",
    "delivery",
    "draft",
    "estimate",
    "expenses",
    "family",
    "insurance",
    "invoice",
    "letter",
    "list",
    "minutes",
    "notes",
    "offer",
    "orders",
    "passport",
    "payments",
    "plan",
    "project",
    "receipt",
    "report",
    "salary",
    "statement",
    "summary",
    "tax",
    "travel",
];
const COMPANIES: &[&str] = &[
    "Alder",
    "Birchwood",
    "Calder",
    "Dunmore",
    "Eastgate",
    "Fairview",
    "Glenn",
    "Harbour",
    "Ironside",
    "Juniper",
    "Kestrel",
    "Lakeside",
    "Marlow",
    "Northfield",
    "Oakham",
    "Pemberton",
    "Quarry",
    "Redfern",
    "Stanton",
    "Thornhill",
    "Underwood",
    "Westbrook",
];
const SENTENCES: &[&str] = &[
    "Thank you for your message of last week.",
    "The goods left the warehouse today and should arrive within a few working days.",
    "Please check the figures and let us know if anything is missing.",
    "We agreed to meet again at the beginning of next month.",
    "The remaining amount is due within thirty days.",
    "The agreement renews itself unless either side ends it in writing.",
    "Repairs are paid by the owner, small parts by the tenant.",
    "The second quarter went better than planned.",
    "Travel costs are paid back against the original receipts.",
    "The old version is still in the archive.",
    "Nobody has answered the question about the delivery address yet.",
    "The supplier looks after the equipment listed in the annex.",
    "Prices do not include tax.",
    "A copy goes to the accounts department.",
    "We would be glad to answer any questions by telephone.",
    "The list will be brought up to date at the end of the year.",
];

fn one<'a>(r: &mut impl Rng, of: &[&'a str]) -> &'a str {
    of.choose(r).copied().unwrap_or_default()
}

fn capital(word: &str) -> String {
    let mut c = word.chars();
    c.next()
        .map(|f| f.to_uppercase().chain(c).collect())
        .unwrap_or_default()
}

/// A name like those people give, without an ending. `hidden`: Linux hides by a leading dot.
fn name(r: &mut impl Rng, hidden: bool) -> String {
    let gap = one(r, &[" ", "-", "_"]);
    let mut words = vec![one(r, SUBJECTS).to_string()];
    if r.gen_bool(0.5) {
        words.push(one(r, COMPANIES).to_string());
    }
    if r.gen_bool(0.7) {
        words.push(match r.gen_range(0..3) {
            0 => r.gen_range(2016..2027).to_string(),
            1 => format!("{:04}", r.gen_range(1..10_000)),
            _ => format!("v{}", r.gen_range(1..9)),
        });
    }
    if r.gen_bool(0.5) {
        words[0] = capital(&words[0]);
    }
    let dot = if hidden { "." } else { "" };
    format!("{dot}{}{gap}{}", one(r, LEADS), words.join(gap))
}

/// A few paragraphs.
fn paragraphs(r: &mut impl Rng) -> Vec<String> {
    (0..r.gen_range(2..14))
        .map(|_| {
            let n = r.gen_range(2..7);
            let picked: Vec<&str> = SENTENCES.choose_multiple(r, n).copied().collect();
            picked.join(" ")
        })
        .collect()
}

fn date(r: &mut impl Rng) -> String {
    format!(
        "{}-{:02}-{:02}",
        r.gen_range(2018..2027),
        r.gen_range(1..13),
        r.gen_range(1..29)
    )
}

fn table(r: &mut impl Rng) -> String {
    let mut s = String::from("date,reference,company,amount\r\n");
    for _ in 0..r.gen_range(12..400) {
        s.push_str(&format!(
            "{},{:05},{},{}.{:02}\r\n",
            date(r),
            r.gen_range(1..100_000),
            one(r, COMPANIES),
            r.gen_range(5..20_000),
            r.gen_range(0..100)
        ));
    }
    s
}

fn letter(r: &mut impl Rng) -> String {
    format!(
        "{}\r\n\r\nDear {},\r\n\r\n{}\r\n\r\nKind regards\r\n{} Ltd\r\n",
        date(r),
        one(r, COMPANIES),
        paragraphs(r).join("\r\n\r\n"),
        one(r, COMPANIES)
    )
}

fn rich_text(r: &mut impl Rng) -> String {
    format!(
        "{{\\rtf1\\ansi\\deff0{{\\fonttbl{{\\f0 Arial;}}}}\\f0\\fs{} {}\\par\\par {}\\par}}\r\n",
        r.gen_range(20..27),
        date(r),
        paragraphs(r).join("\\par\\par ")
    )
}

/// A PDF page with some lines of text.
fn pdf(r: &mut impl Rng) -> String {
    let mut text = format!(
        "BT /F1 {} Tf 14 TL 56 780 Td ({} {}) Tj T*",
        r.gen_range(9..12),
        one(r, COMPANIES),
        date(r)
    );
    for p in paragraphs(r) {
        for line in p.split_inclusive(". ") {
            text.push_str(&format!(" ({}) Tj T*", line.trim()));
        }
    }
    text.push_str(" ET");
    let objects = [
        "<< /Type /Catalog /Pages 2 0 R >>".to_string(),
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_string(),
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Contents 4 0 R \
         /Resources << /Font << /F1 5 0 R >> >> >>"
            .to_string(),
        format!("<< /Length {} >>\nstream\n{text}\nendstream", text.len()),
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_string(),
    ];
    let mut out = String::from("%PDF-1.4\n");
    let mut at = vec![];
    for (i, o) in objects.iter().enumerate() {
        at.push(out.len());
        out.push_str(&format!("{} 0 obj\n{o}\nendobj\n", i + 1));
    }
    let table = out.len();
    out.push_str(&format!("xref\n0 {}\n0000000000 65535 f \n", at.len() + 1));
    for a in &at {
        out.push_str(&format!("{a:010} 00000 n \n"));
    }
    out.push_str(&format!(
        "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{table}\n%%EOF\n",
        at.len() + 1
    ));
    out
}

/// Ending and content of a new file.
fn document(r: &mut impl Rng) -> (&'static str, Vec<u8>) {
    let (ending, text) = match r.gen_range(0..4) {
        0 => ("csv", table(r)),
        1 => ("txt", letter(r)),
        2 => ("rtf", rich_text(r)),
        _ => ("pdf", pdf(r)),
    };
    (ending, text.into_bytes())
}

/// The folders watched beside people's homes, as far as they are on this device.
pub fn shared(sys: &dyn Sys, folders: &[String]) -> Vec<Home> {
    if !sys.is_real() {
        return vec![];
    }
    folders
        .iter()
        .map(|f| Path::new(f.trim()))
        .filter(|f| f.is_absolute())
        .filter_map(plain)
        .map(|dir| Home {
            dir,
            uid: 0,
            gid: 0,
            shared: true,
        })
        .collect()
}

/// A folder without links on the way, so later steps can insist on there being none.
fn plain(dir: &Path) -> Option<PathBuf> {
    let d = std::fs::canonicalize(dir).ok().filter(|d| d.is_dir())?;
    let s = d.to_string_lossy();
    // A share on another machine is that machine's to watch.
    if s.starts_with(r"\\?\UNC\") {
        return None;
    }
    Some(PathBuf::from(s.strip_prefix(r"\\?\").unwrap_or(&s)))
}

/// Home folders of the people on this device.
pub fn homes(sys: &dyn Sys) -> Vec<Home> {
    let mut v = match sys.platform() {
        mdm_core::Platform::Linux => sys
            .read_string(Path::new("/etc/passwd"))
            .ok()
            .flatten()
            .map(|p| from_passwd(&p))
            .unwrap_or_default(),
        #[cfg(windows)]
        mdm_core::Platform::Windows if sys.is_real() => profiles(),
        _ => vec![],
    };
    if sys.is_real() {
        v.retain_mut(|h| match plain(&h.dir) {
            Some(d) => {
                h.dir = d;
                true
            }
            None => false,
        });
    }
    v
}

fn from_passwd(passwd: &str) -> Vec<Home> {
    passwd
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            let (uid, gid) = (f.get(2)?.parse().ok()?, f.get(3)?.parse().ok()?);
            let dir = PathBuf::from(f.get(5)?);
            let person = (1000..60_000).contains(&uid) || uid == 0;
            // A home that is the root folder or directly below it isn't one person's.
            (person && dir.has_root() && (uid == 0 || dir.components().count() > 2)).then_some(
                Home {
                    dir,
                    uid,
                    gid,
                    shared: false,
                },
            )
        })
        .collect()
}

#[cfg(windows)]
fn profiles() -> Vec<Home> {
    use winreg::enums::HKEY_LOCAL_MACHINE;
    let Ok(list) = winreg::RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList")
    else {
        return vec![];
    };
    list.enum_keys()
        .flatten()
        .filter_map(|sid| crate::app_control::windows::profile_of_sid(&sid))
        .map(|p| Home {
            dir: PathBuf::from(p),
            uid: 0,
            gid: 0,
            shared: false,
        })
        .collect()
}

/// Loose decoys lie beside people's files: many programs do a folder's files before the folders in
/// it. Never fewer than three, because three changed decoys are enough to act.
const LOOSE: usize = 3;
/// And some in a folder of their own, for programs that go into folders first.
const IN_FOLDER: usize = 4;

/// Makes the decoys that are missing in and below `homes` where changes count (`counts`), and
/// removes those made earlier in other places. `note` hears of each before it is made. Returns
/// which are there now.
pub fn settle(
    homes: &[Home],
    had: &[Decoy],
    counts: &dyn Fn(&str) -> bool,
    note: &mut dyn FnMut(&Decoy),
) -> (Vec<Decoy>, Vec<String>) {
    let (mut have, mut problems) = (vec![], vec![]);
    let mut guarded: Vec<PathBuf> = vec![];
    for h in homes {
        let below = if h.shared { &BELOW[..1] } else { BELOW };
        for b in below {
            let dir = if b.is_empty() {
                h.dir.clone()
            } else {
                h.dir.join(b)
            };
            // Only where the person has such a folder, and one the list can name.
            let there = std::fs::symlink_metadata(&dir).is_ok_and(|m| m.is_dir());
            let counted = dir.join("a.txt").to_str().is_some_and(counts);
            // A shared folder may be named twice, or hold a home.
            if !there || !counted || guarded.contains(&dir) {
                continue;
            }
            // One that a program changed stays as a trace, and a new one takes its place.
            let mut kept: Vec<Decoy> = had
                .iter()
                .filter(|d| d.guards() == Some(dir.as_path()))
                .filter(|d| match os::unchanged(&d.path, &d.sha256) {
                    Ok(same) => same,
                    Err(e) => e.kind() != io::ErrorKind::NotFound,
                })
                .cloned()
                .collect();
            if let Err(e) = fill(&dir, h, &mut kept, note) {
                problems.push(format!("decoys in {}: {e}", dir.display()));
            }
            have.extend(kept);
            guarded.push(dir);
        }
    }
    let mut folders = vec![];
    for d in had {
        if guarded.iter().any(|g| d.guards() == Some(g.as_path())) {
            continue;
        }
        match os::remove(&d.path, &d.sha256) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => {
                problems.push(format!("decoy {}: {e}", d.path.display()));
                have.push(d.clone());
            }
            _ if d.folder => folders.extend(d.path.parent()),
            _ => {}
        }
    }
    folders.dedup();
    for f in folders {
        // Anything left in the folder keeps it.
        let _ = os::remove_folder(f);
    }
    (have, problems)
}

/// Makes what is missing in one guarded folder.
fn fill(
    dir: &Path,
    h: &Home,
    kept: &mut Vec<Decoy>,
    note: &mut dyn FnMut(&Decoy),
) -> io::Result<()> {
    let mut r = rand::thread_rng();
    for (folder, least) in [(true, IN_FOLDER), (false, LOOSE)] {
        let mine: Vec<&Decoy> = kept.iter().filter(|d| d.folder == folder).collect();
        let n = mine.len();
        if n >= least {
            continue;
        }
        let want = if n == 0 {
            r.gen_range(least..least + 4)
        } else {
            least
        };
        let place = match mine.first().and_then(|d| d.path.parent()) {
            Some(p) => p.to_path_buf(),
            None if !folder => dir.to_path_buf(),
            None => again(|| {
                let p = dir.join(name(&mut r, cfg!(unix)));
                os::make_folder(&p, h).map(|()| p)
            })?,
        };
        for _ in n..want {
            let made = again(|| {
                let (ending, content) = document(&mut r);
                let called = name(&mut r, cfg!(unix) && !folder);
                let d = Decoy {
                    path: place.join(format!("{called}.{ending}")),
                    sha256: hex::encode(Sha256::digest(&content)),
                    folder,
                };
                // Never over one of people's files, and never take one for a decoy.
                if std::fs::symlink_metadata(&d.path).is_ok() {
                    return Err(io::ErrorKind::AlreadyExists.into());
                }
                note(&d);
                let age = Duration::from_secs(r.gen_range(20 * 86_400..1000 * 86_400));
                let when = SystemTime::now() - age;
                os::write(&d.path, &content, when, h, !folder).map(|()| d)
            })?;
            kept.push(made);
        }
    }
    Ok(())
}

/// Another random name where the first is taken.
fn again<T>(mut f: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    for _ in 0..5 {
        match f() {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            other => return other,
        }
    }
    Err(io::Error::other("no free name"))
}

/// Whether a file still has this content; it is read no further than a decoy can be long.
fn is_content(f: &mut File, sha256: &str) -> bool {
    const MOST: u64 = 1 << 20;
    let mut b = vec![];
    f.metadata().is_ok_and(|m| m.is_file() && m.len() <= MOST)
        && f.take(MOST + 1).read_to_end(&mut b).is_ok()
        && hex::encode(Sha256::digest(&b)) == sha256
}

#[cfg(unix)]
mod os {
    use super::{is_content, Home};
    use std::ffi::{CString, OsStr};
    use std::fs::{File, FileTimes, Metadata, Permissions};
    use std::io::{self, Write};
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::raw::{c_char, c_int};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::{Component, Path};
    use std::time::SystemTime;

    extern "C" {
        fn openat(dir: c_int, path: *const c_char, flags: c_int, ...) -> c_int;
        fn mkdirat(dir: c_int, path: *const c_char, mode: u32) -> c_int;
        fn unlinkat(dir: c_int, path: *const c_char, flags: c_int) -> c_int;
        fn fchown(fd: c_int, uid: u32, gid: u32) -> c_int;
        fn geteuid() -> u32;
    }

    #[cfg(target_os = "freebsd")]
    mod flags {
        pub const CREAT: i32 = 0x200;
        pub const EXCL: i32 = 0x800;
        pub const NONBLOCK: i32 = 0x4;
        pub const DIRECTORY: i32 = 0x0002_0000;
        pub const NOFOLLOW: i32 = 0x100;
        pub const CLOEXEC: i32 = 0x0010_0000;
        pub const REMOVEDIR: i32 = 0x800;
    }
    #[cfg(not(target_os = "freebsd"))]
    mod flags {
        pub const CREAT: i32 = 0o100;
        pub const EXCL: i32 = 0o200;
        pub const NONBLOCK: i32 = 0o4000;
        pub const CLOEXEC: i32 = 0o2_000_000;
        pub const REMOVEDIR: i32 = 0x200;
        // The kernel numbers these two differently on Arm.
        #[cfg(any(target_arch = "aarch64", target_arch = "arm"))]
        pub const DIRECTORY: i32 = 0o40_000;
        #[cfg(any(target_arch = "aarch64", target_arch = "arm"))]
        pub const NOFOLLOW: i32 = 0o100_000;
        #[cfg(not(any(target_arch = "aarch64", target_arch = "arm")))]
        pub const DIRECTORY: i32 = 0o200_000;
        #[cfg(not(any(target_arch = "aarch64", target_arch = "arm")))]
        pub const NOFOLLOW: i32 = 0o400_000;
    }
    use flags::*;

    fn open(dir: &File, name: &OsStr, how: c_int) -> io::Result<File> {
        let c = CString::new(name.as_bytes())?;
        // SAFETY: an open folder and a NUL-terminated name; the result is checked.
        let fd = unsafe { openat(dir.as_raw_fd(), c.as_ptr(), how | NOFOLLOW | CLOEXEC, 0o600) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a new descriptor that nobody else owns.
        Ok(unsafe { File::from_raw_fd(fd) })
    }

    /// Opens a folder from the root on; a link anywhere on the way is an error.
    fn walk(path: &Path) -> io::Result<File> {
        let mut at = File::open("/")?;
        for c in path.components() {
            match c {
                Component::RootDir => {}
                Component::Normal(n) => at = open(&at, n, DIRECTORY)?,
                _ => return Err(io::Error::other("not a plain path")),
            }
        }
        Ok(at)
    }

    /// Gives a new file or folder to the person, or makes it like the shared folder it is in.
    fn own(f: &File, h: &Home, like: &Metadata, most: u32) -> io::Result<()> {
        let (uid, gid) = if h.shared {
            (like.uid(), like.gid())
        } else {
            (h.uid, h.gid)
        };
        // SAFETY: plain calls on an open descriptor.
        if unsafe { geteuid() } == 0 && unsafe { fchown(f.as_raw_fd(), uid, gid) } != 0 {
            return Err(io::Error::last_os_error());
        }
        if h.shared {
            f.set_permissions(Permissions::from_mode((like.mode() & most) | 0o600))?;
        }
        Ok(())
    }

    /// The open folder a path lies in, and its name there.
    fn place(path: &Path) -> io::Result<(File, &OsStr)> {
        let (Some(up), Some(name)) = (path.parent(), path.file_name()) else {
            return Err(io::Error::other("no folder"));
        };
        Ok((walk(up)?, name))
    }

    fn unlink(up: &File, name: &OsStr, how: c_int) -> io::Result<()> {
        let c = CString::new(name.as_bytes())?;
        // SAFETY: an open folder and a NUL-terminated name.
        if unsafe { unlinkat(up.as_raw_fd(), c.as_ptr(), how) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub fn make_folder(path: &Path, h: &Home) -> io::Result<()> {
        let (up, name) = place(path)?;
        let c = CString::new(name.as_bytes())?;
        // SAFETY: an open folder and a NUL-terminated name.
        if unsafe { mkdirat(up.as_raw_fd(), c.as_ptr(), 0o700) } != 0 {
            return Err(io::Error::last_os_error());
        }
        own(&open(&up, name, DIRECTORY)?, h, &up.metadata()?, 0o777)
    }

    pub fn write(
        path: &Path,
        content: &[u8],
        when: SystemTime,
        h: &Home,
        _loose: bool,
    ) -> io::Result<()> {
        let (up, name) = place(path)?;
        let mut f = open(&up, name, 1 | CREAT | EXCL)?;
        f.write_all(content)?;
        own(&f, h, &up.metadata()?, 0o666)?;
        f.set_times(FileTimes::new().set_modified(when).set_accessed(when))
    }

    pub fn unchanged(path: &Path, sha256: &str) -> io::Result<bool> {
        let (up, name) = place(path)?;
        Ok(is_content(&mut open(&up, name, NONBLOCK)?, sha256))
    }

    /// Removes it unless it was changed.
    pub fn remove(path: &Path, sha256: &str) -> io::Result<()> {
        let (up, name) = place(path)?;
        if is_content(&mut open(&up, name, NONBLOCK)?, sha256) {
            unlink(&up, name, 0)?;
        }
        Ok(())
    }

    pub fn remove_folder(path: &Path) -> io::Result<()> {
        let (up, name) = place(path)?;
        unlink(&up, name, REMOVEDIR)
    }
}

#[cfg(windows)]
mod os {
    use super::{is_content, Home};
    use std::fs::{File, FileTimes, OpenOptions};
    use std::io::{self, Write};
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::fs::{FileTimesExt, OpenOptionsExt};
    use std::os::windows::io::AsRawHandle;
    use std::path::Path;
    use std::time::SystemTime;
    use windows_sys::Win32::Storage::FileSystem::{
        FileDispositionInfo, GetFileAttributesW, GetFinalPathNameByHandleW, SetFileAttributesW,
        SetFileInformationByHandle, DELETE, FILE_ATTRIBUTE_HIDDEN, FILE_DISPOSITION_INFO,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ,
        FILE_GENERIC_WRITE, INVALID_FILE_ATTRIBUTES,
    };

    fn lower(p: &str) -> String {
        p.strip_prefix(r"\\?\").unwrap_or(p).to_lowercase()
    }

    /// Whether the open file really is the one with this path: no link led elsewhere.
    fn is_at(f: &File, path: &Path) -> bool {
        let mut b = vec![0u16; 1024];
        // SAFETY: an open handle and a buffer of the stated size.
        let n = unsafe {
            GetFinalPathNameByHandleW(f.as_raw_handle(), b.as_mut_ptr(), b.len() as u32, 0)
        } as usize;
        n > 0 && n < b.len() && {
            let real = String::from_utf16_lossy(&b[..n]);
            lower(&real) == lower(&path.to_string_lossy())
        }
    }

    fn delete(f: &File) -> io::Result<()> {
        let d = FILE_DISPOSITION_INFO { DeleteFile: true };
        // SAFETY: an open handle with DELETE access and a structure of the stated size.
        let ok = unsafe {
            SetFileInformationByHandle(
                f.as_raw_handle(),
                FileDispositionInfo,
                &d as *const _ as *const _,
                std::mem::size_of::<FILE_DISPOSITION_INFO>() as u32,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn open(path: &Path, access: u32) -> io::Result<File> {
        OpenOptions::new()
            .access_mode(access)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)
    }

    /// Opens what is really at this path.
    fn at(path: &Path, access: u32) -> io::Result<File> {
        let f = open(path, access)?;
        if is_at(&f, path) {
            Ok(f)
        } else {
            Err(io::Error::other("a link leads elsewhere"))
        }
    }

    pub fn make_folder(path: &Path, _h: &Home) -> io::Result<()> {
        std::fs::create_dir(path)?;
        let w: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
        // SAFETY: NUL-terminated path. Only hides the folder; a failure doesn't matter.
        unsafe {
            let a = GetFileAttributesW(w.as_ptr());
            if a != INVALID_FILE_ATTRIBUTES {
                SetFileAttributesW(w.as_ptr(), a | FILE_ATTRIBUTE_HIDDEN);
            }
        }
        Ok(())
    }

    pub fn write(
        path: &Path,
        content: &[u8],
        when: SystemTime,
        _h: &Home,
        loose: bool,
    ) -> io::Result<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .access_mode(FILE_GENERIC_WRITE | DELETE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .attributes(if loose { FILE_ATTRIBUTE_HIDDEN } else { 0 })
            .open(path)?;
        if !is_at(&f, path) {
            delete(&f)?;
            return Err(io::Error::other("a link leads elsewhere"));
        }
        f.write_all(content)?;
        let t = FileTimes::new().set_modified(when).set_accessed(when);
        f.set_times(t.set_created(when))
    }

    pub fn unchanged(path: &Path, sha256: &str) -> io::Result<bool> {
        Ok(is_content(&mut at(path, FILE_GENERIC_READ)?, sha256))
    }

    /// Removes it unless it was changed. Delete access from the start: what is compared is what
    /// is deleted.
    pub fn remove(path: &Path, sha256: &str) -> io::Result<()> {
        let mut f = at(path, FILE_GENERIC_READ | DELETE)?;
        if is_content(&mut f, sha256) {
            delete(&f)?;
        }
        Ok(())
    }

    pub fn remove_folder(path: &Path) -> io::Result<()> {
        delete(&at(path, FILE_GENERIC_READ | DELETE)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mdm_core::ransomware::{look, Content};

    fn home() -> Home {
        let d = std::env::temp_dir().join(format!("mydm-decoy-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(d.join("Documents")).unwrap();
        let d = std::fs::canonicalize(&d).unwrap();
        let s = d.to_string_lossy();
        Home {
            dir: PathBuf::from(s.strip_prefix(r"\\?\").unwrap_or(&s)),
            uid: 1000,
            gid: 1000,
            shared: false,
        }
    }

    fn make(homes: &[Home], had: &[Decoy]) -> Vec<Decoy> {
        let mut noted = vec![];
        let (have, p) = settle(homes, had, &|_| true, &mut |d| noted.push(d.clone()));
        assert!(p.is_empty(), "{p:?}");
        // Each new one was put on the list first.
        assert!(have.iter().all(|d| had.contains(d) || noted.contains(d)));
        assert!(have.iter().all(|d| d.path.is_file()));
        have
    }

    fn remove(had: &[Decoy]) -> (Vec<Decoy>, Vec<String>) {
        settle(&[], had, &|_| false, &mut |_| panic!("nothing is made"))
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut v: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().to_uppercase())
            .collect();
        v.sort();
        v
    }

    #[test]
    fn valid_documents_and_names() {
        let mut r = rand::thread_rng();
        for _ in 0..300 {
            let (ending, b) = document(&mut r);
            assert_eq!(look(&format!("a.{ending}"), &b, &[]), Content::Intact);
            assert!(b.len() > 100 && b.len() < 1 << 20);
            let n = name(&mut r, true);
            assert!(n.starts_with('.') && !n.to_lowercase().contains("mydm"));
            // Before every letter.
            assert!(name(&mut r, false).as_bytes()[0] < b'A');
            // Nothing Windows refuses in a name.
            assert!(!n.contains(['<', '>', ':', '"', '/', '\\', '|', '?', '*']));
        }
    }

    #[test]
    fn made_kept_and_removed() {
        let h = home();
        let docs = h.dir.join("Documents");
        let homes = [h.clone()];
        let have = make(&homes, &[]);
        // The home folder and Documents; there is no Pictures. In each a folder and loose ones.
        for dir in [&h.dir, &docs] {
            let of = |folder: bool| {
                have.iter()
                    .filter(|d| d.folder == folder && d.guards() == Some(dir.as_path()))
                    .count()
            };
            assert!((LOOSE..LOOSE + 4).contains(&of(false)));
            assert!((IN_FOLDER..IN_FOLDER + 4).contains(&of(true)));
        }
        assert_eq!(make(&homes, &have), have);

        // For one deleted or changed there is a new one; the changed one stays, also at the end.
        let loose: Vec<&Decoy> = have.iter().filter(|d| !d.folder).collect();
        std::fs::remove_file(&loose[0].path).unwrap();
        std::fs::write(&loose[1].path, b"mine now").unwrap();
        let next = make(&homes, &have);
        assert!(!next.contains(loose[0]) && !next.contains(loose[1]));
        let beside = next
            .iter()
            .filter(|d| !d.folder && d.guards() == loose[0].guards());
        assert!(beside.count() >= LOOSE);
        assert_eq!(remove(&next), (vec![], vec![]));
        assert_eq!(std::fs::read(&loose[1].path).unwrap(), b"mine now");
        // People's own folders stay, without anything else of ours.
        assert_eq!((names(&h.dir).len(), names(&docs).len()), (2, 0));
        std::fs::remove_dir_all(&h.dir).unwrap();
    }

    #[test]
    fn different_everywhere() {
        let (a, b) = (home(), home());
        let have = make(&[a.clone(), b.clone()], &[]);
        let mut sums: Vec<_> = have.iter().map(|d| &d.sha256).collect();
        sums.sort();
        sums.dedup();
        assert_eq!(sums.len(), have.len());
        assert_ne!(names(&a.dir), names(&b.dir));
        // Nor do their dates say they were made together.
        let mut times: Vec<_> = have
            .iter()
            .map(|d| d.path.metadata().unwrap().modified().unwrap())
            .collect();
        times.sort();
        times.dedup();
        assert!(times.len() > have.len() / 2);
        let yesterday = SystemTime::now() - Duration::from_secs(86_400);
        assert!(times.iter().all(|t| *t < yesterday));
        for h in [a, b] {
            std::fs::remove_dir_all(h.dir).unwrap();
        }
    }

    #[test]
    fn met_first_and_only_where_changes_count() {
        let h = home();
        let docs = h.dir.join("Documents");
        for n in ["Accounts.xlsx", "_old.txt", "a.docx"] {
            std::fs::write(docs.join(n), b"x").unwrap();
        }
        // A shared folder gets them at its top only, also when it is named twice.
        let share = Home {
            shared: true,
            ..h.clone()
        };
        let have = make(&[share.clone(), share], &[]);
        assert!(have.iter().all(|d| d.guards() == Some(h.dir.as_path())));
        let (have, _) = settle(
            std::slice::from_ref(&h),
            &have,
            &|p| p.contains("Documents"),
            &mut |_| {},
        );
        assert!(have.iter().all(|d| d.guards() == Some(docs.as_path())));
        assert_eq!(names(&h.dir), ["DOCUMENTS"]);
        let n = names(&docs);
        assert_eq!(n[n.len() - 3..], ["A.DOCX", "ACCOUNTS.XLSX", "_OLD.TXT"]);
        std::fs::remove_dir_all(&h.dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn links_are_not_followed() {
        let (h, other) = (home(), home());
        let have = make(std::slice::from_ref(&h), &[]);
        let inside = have.iter().find(|d| d.folder).unwrap();
        // Somebody puts a link where the agent's folder was, with a copy of the file behind it.
        let place = inside.path.parent().unwrap();
        let copy = other.dir.join(inside.path.file_name().unwrap());
        std::fs::copy(&inside.path, &copy).unwrap();
        std::fs::remove_dir_all(place).unwrap();
        std::os::unix::fs::symlink(&other.dir, place).unwrap();
        let (left, p) = remove(std::slice::from_ref(inside));
        assert!(left.len() == 1 && p.len() == 1, "{left:?} {p:?}");
        assert!(copy.exists());
        // And none is made behind a link.
        std::fs::remove_dir_all(h.dir.join("Documents")).unwrap();
        std::os::unix::fs::symlink(&other.dir, h.dir.join("Documents")).unwrap();
        make(std::slice::from_ref(&h), &[]);
        assert_eq!(names(&other.dir).len(), 2);
        for d in [h.dir, other.dir] {
            std::fs::remove_dir_all(d).unwrap();
        }
    }

    #[test]
    fn people_from_passwd() {
        let p = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1::/usr/sbin:/usr/sbin/nologin\n\
                 ann:x:1000:1000::/home/ann:/bin/bash\nodd:x:1001:1001::/:/bin/sh\n\
                 nobody:x:65534:65534::/nonexistent:/usr/sbin/nologin\n";
        let h = from_passwd(p);
        let dirs: Vec<_> = h.iter().map(|h| h.dir.to_string_lossy()).collect();
        assert_eq!(dirs, ["/root", "/home/ann"]);
    }
}
