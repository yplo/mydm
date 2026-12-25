// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Unpacking archive apps and the folder links they use (`plugins::archive_apps`,
//! docs/design/archive-apps-and-script-packages.md). What an archive may contain is decided in
//! `mdm_core::archive_app`; here are the files.

use mdm_core::archive_app::{self, Kind, Written};
use sha2::{Digest, Sha256};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;

/// A package from the content cache and what to take from it.
pub struct Package<'a> {
    pub file: &'a Path,
    pub sha256: &'a str,
    pub kind: Kind,
    /// The archive's folder that holds the app.
    pub root: &'a str,
    /// `Kind::Program`: the name the file gets.
    pub program: &'a str,
}

type Make<'a> = &'a mut dyn FnMut(&str) -> io::Result<Box<dyn Write>>;

pub fn sha256(r: &mut dyn Read) -> io::Result<String> {
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 128 * 1024];
    loop {
        match r.read(&mut buf)? {
            0 => return Ok(hex::encode(h.finalize())),
            n => h.update(&buf[..n]),
        }
    }
}

/// Check the hash and unpack from the same open file.
pub fn unpack_from<R: Read + Seek>(
    p: &Package,
    mut r: R,
    make: Make,
) -> Result<Vec<Written>, String> {
    let sha = sha256(&mut r).map_err(|e| e.to_string())?;
    if !sha.eq_ignore_ascii_case(p.sha256) {
        return Err("the package in the cache isn't the one the policy names".into());
    }
    let size = r.seek(SeekFrom::End(0)).map_err(|e| e.to_string())?;
    r.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
    if p.kind == Kind::Zip {
        return archive_app::unpack(r, p.root, None, make);
    }
    archive_app::check_path(p.program)?;
    if size > archive_app::MAX_BYTES {
        return Err("the program is larger than 4 GB".into());
    }
    let mut w = make(p.program).map_err(|e| e.to_string())?;
    io::copy(&mut r, &mut w)
        .and_then(|_| w.flush())
        .map_err(|e| format!("{}: {e}", p.program))?;
    Ok(vec![Written {
        path: p.program.into(),
        size,
        sha256: sha,
    }])
}

/// Unpack into the new folder `dest`.
pub fn unpack(p: &Package, dest: &Path) -> Result<Vec<Written>, String> {
    let say = |e: io::Error| format!("{}: {e}", dest.display());
    if let Some(d) = dest.parent() {
        crate::public_files::make_dirs(d, true).map_err(say)?;
    }
    // Must be new: nothing that lay there before gets mixed with the app.
    std::fs::create_dir(dest).map_err(say)?;
    let f = std::fs::File::open(p.file).map_err(|e| format!("{}: {e}", p.file.display()))?;
    unpack_from(p, io::BufReader::new(f), &mut |path| {
        let mut at = dest.to_path_buf();
        // Checked parts only (archive_app::check_path): no `..`, no drive, no stream.
        at.extend(path.split('/'));
        if let Some(d) = at.parent() {
            std::fs::create_dir_all(d)?;
        }
        let f = std::fs::File::options()
            .write(true)
            .create_new(true)
            .open(&at)?;
        Ok(Box::new(f) as Box<dyn Write>)
    })
}

#[cfg(windows)]
fn make_link(link: &Path, target: &Path) -> io::Result<()> {
    // The names come from the agent and hold letters, digits, dots, hyphens, `_`, `+` only.
    let o = std::process::Command::new("cmd.exe")
        .args(["/d", "/c", "mklink", "/J"])
        .arg(link)
        .arg(target)
        .output()?;
    if o.status.success() {
        return Ok(());
    }
    Err(io::Error::other(
        String::from_utf8_lossy(&o.stderr).trim().to_string(),
    ))
}

#[cfg(unix)]
fn make_link(link: &Path, target: &Path) -> io::Result<()> {
    std::os::unix::fs::symlink(target, link)
}

/// Removes the link only: `remove_dir` refuses a real folder that holds anything.
pub fn remove_dir_link(link: &Path) -> io::Result<()> {
    #[cfg(windows)]
    let r = std::fs::remove_dir(link);
    #[cfg(unix)]
    let r = std::fs::remove_file(link);
    match r {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        r => r,
    }
}

/// Whether something runs from the folder ([`crate::sys::Sys::runs_from`]). Windows closes a
/// program's file once it is loaded, so its folder can be renamed all the same; what it does refuse
/// is to open a loaded program or library for writing. Nothing is written here.
#[cfg(windows)]
pub fn runs_from(dir: &Path) -> bool {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    // Held by another program, a locked part, loaded into memory.
    const HELD: [i32; 3] = [32, 33, 1224];
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    entries.flatten().any(|e| match e.file_type() {
        Ok(t) if t.is_dir() => runs_from(&e.path()),
        Ok(t) if t.is_file() => std::fs::OpenOptions::new()
            .write(true)
            .share_mode(7)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(e.path())
            .is_err_and(|e| e.raw_os_error().is_some_and(|c| HELD.contains(&c))),
        _ => false,
    })
}

/// The new link is made beside the old one first, so the time without a link is one rename.
pub fn set_dir_link(link: &Path, target: &Path) -> io::Result<()> {
    let next = link.with_extension("next");
    remove_dir_link(&next)?;
    make_link(&next, target)?;
    remove_dir_link(link)?;
    std::fs::rename(&next, link)
}

/// Files unpacked in memory, for tests.
pub type Made = std::sync::Arc<std::sync::Mutex<std::collections::BTreeMap<String, Vec<u8>>>>;

pub struct Memory(String, Made);

impl Memory {
    pub fn new(path: &str, made: &Made) -> Memory {
        made.lock().unwrap().insert(path.into(), vec![]);
        Memory(path.into(), made.clone())
    }
}

impl Write for Memory {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        if let Some(f) = self.1.lock().unwrap().get_mut(&self.0) {
            f.extend_from_slice(b);
        }
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn a_running_program_is_noticed() {
        let d = std::env::temp_dir().join(format!("mydm-runs-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(d.join("a").join("bin")).unwrap();
        std::fs::write(d.join("a").join("readme.txt"), "x").unwrap();
        let exe = d.join("a").join("bin").join("wait.exe");
        let windows = std::env::var("SystemRoot").unwrap();
        std::fs::copy(format!(r"{windows}\System32\ping.exe"), &exe).unwrap();
        // A scanner may look at a new file for a moment.
        let becomes = |dir: &Path, want: bool| {
            (0..100).any(|_| {
                std::thread::sleep(std::time::Duration::from_millis(100));
                runs_from(dir) == want
            })
        };
        assert!(becomes(&d.join("a"), false));
        let mut child = std::process::Command::new(&exe)
            .args(["-n", "60", "127.0.0.1"])
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        assert!(becomes(&d.join("a"), true));
        // The reason to ask: the folder can be renamed all the same.
        std::fs::rename(d.join("a"), d.join("b")).unwrap();
        assert!(runs_from(&d.join("b")));
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(becomes(&d.join("b"), false));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn links_move_and_go_without_their_target() {
        let d = std::env::temp_dir().join(format!("mydm-link-{}", uuid::Uuid::new_v4()));
        let (a, b, link) = (d.join("a-1.0"), d.join("b-2.0"), d.join("current"));
        for (p, text) in [(&a, "one"), (&b, "two")] {
            std::fs::create_dir_all(p).unwrap();
            std::fs::write(p.join("x"), text).unwrap();
        }
        for (p, text) in [(&a, "one"), (&b, "two")] {
            set_dir_link(&link, p).unwrap();
            assert_eq!(std::fs::read_to_string(link.join("x")).unwrap(), text);
        }
        assert!(std::fs::read_link(&link).unwrap().ends_with("b-2.0"));
        remove_dir_link(&link).unwrap();
        remove_dir_link(&link).unwrap();
        assert!(b.join("x").exists() && a.join("x").exists());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_single_program_is_checked_and_written_under_its_name() {
        let d = std::env::temp_dir().join(format!("mydm-prog-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&d).unwrap();
        let file = d.join("package");
        std::fs::write(&file, b"MZ").unwrap();
        let sha = sha256(&mut &b"MZ"[..]).unwrap();
        let mut p = Package {
            file: &file,
            sha256: &sha,
            kind: Kind::Program,
            root: "",
            program: "jq.exe",
        };
        let w = unpack(&p, &d.join("out")).unwrap();
        assert_eq!((w[0].path.as_str(), w[0].size), ("jq.exe", 2));
        assert!(d.join("out").join("jq.exe").exists());
        assert!(
            unpack(&p, &d.join("out")).is_err(),
            "only into a new folder"
        );
        let other = "0".repeat(64);
        p.sha256 = &other;
        assert!(unpack(&p, &d.join("out2")).unwrap_err().contains("cache"));
        std::fs::remove_dir_all(&d).unwrap();
    }
}
