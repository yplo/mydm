// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The programs in an app's own folders on Windows (docs/design/app-provenance-tracing.md, "Changed
//! and new files"; security path).
//!
//! Right after an install the agent hashes every program and library in the app's folders, and app
//! control approves exactly those ([`crate::app_origin::AppTrace::hashed`]). Later looks find what
//! was added or changed since, which is reported and stays blocked until an app list approves it.

use crate::install_trace::{hash, Traced, MAX_FILES};
use crate::sys::Sys;
use chrono::{DateTime, Utc};
use mdm_core::provenance::{FileScan, Signed};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::PathBuf;

/// Folders with more files of any kind than this are not looked through.
const MAX_ENTRIES: usize = 50_000;

/// A program as it was found, with what tells whether it must be hashed again.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Found {
    #[serde(flatten)]
    pub file: Traced,
    pub size: u64,
    /// Last change, in milliseconds since 1970.
    pub modified: i64,
    /// The last malware scan of exactly this file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scan: Option<FileScan>,
}

/// How often files that no approval covers are scanned.
const SCAN_HOURS: i64 = 24;

/// Has Microsoft Defender scan the folders when one of `open` (paths, see [`key`]) is due, and notes
/// the result on every file that was in them. Nothing is noted when Defender is off or its answer
/// isn't clear. It only looks: what it finds is left to Defender's own protection.
pub fn malware_scan(
    sys: &dyn Sys,
    folders: &[String],
    found: &mut [Found],
    open: &BTreeSet<String>,
    at: DateTime<Utc>,
) {
    let due = |f: &Found| {
        open.contains(&key(&f.file.path))
            && f.scan
                .as_ref()
                .is_none_or(|s| (at - s.at).num_hours().abs() >= SCAN_HOURS)
    };
    if !found.iter().any(due) {
        return;
    }
    let Some((tool, signatures)) = defender(sys) else {
        return;
    };
    let mut threats = vec![];
    for dir in folders {
        let Ok(o) = sys.run(
            &tool,
            &[
                "-Scan",
                "-ScanType",
                "3",
                "-File",
                dir,
                "-DisableRemediation",
            ],
        ) else {
            return;
        };
        match parse_scan(o.code, &o.stdout) {
            Some(t) => threats.extend(t),
            None => return,
        }
    }
    for f in found {
        let path = key(&f.file.path);
        let hit = threats
            .iter()
            .find(|(_, file)| file.as_ref().is_none_or(|x| key(x) == path));
        f.scan = Some(FileScan {
            at,
            signatures,
            found: hit.map(|(name, _)| name.clone()),
        });
    }
}

/// Defender's command line tool and the date of its signatures, while Defender is on.
fn defender(sys: &dyn Sys) -> Option<(String, DateTime<Utc>)> {
    let script = "$m = Get-MpComputerStatus -ErrorAction Stop; \
        $p = (Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows Defender' -ErrorAction Stop).InstallLocation; \
        if ($m.AMServiceEnabled -and $m.AntivirusEnabled) { \
        \"$($m.AntivirusSignatureLastUpdated.ToUniversalTime().ToString('o'))|$p\" }";
    let o = sys
        .run(
            "powershell.exe",
            &["-NoProfile", "-NonInteractive", "-Command", script],
        )
        .ok()
        .filter(|o| o.code == 0)?;
    let (at, dir) = o.stdout.trim().split_once('|')?;
    let at = DateTime::parse_from_rfc3339(at).ok()?.with_timezone(&Utc);
    let dir = dir.trim_end_matches('\\');
    (!dir.is_empty()).then(|| (format!("{dir}\\MpCmdRun.exe"), at))
}

/// What MpCmdRun says: the threats, each with its file when it names one. `None`: no clear answer,
/// which is never taken for "clean" (it ends with 2 for a threat and for an error alike).
fn parse_scan(code: i32, out: &str) -> Option<Vec<(String, Option<String>)>> {
    if code == 0 && out.contains("found no threats") {
        return Some(vec![]);
    }
    let value = |l: &str| l.split_once(':').map(|(_, v)| v.trim().to_string());
    let mut threats: Vec<(String, Option<String>)> = vec![];
    let mut name: Option<String> = None;
    let mut named = true;
    for l in out.lines().map(str::trim) {
        let low = l.to_lowercase();
        if low.starts_with("threat") && !low.starts_with("threat information") {
            if let (Some(n), false) = (&name, named) {
                threats.push((n.clone(), None));
            }
            name = value(l).filter(|v| !v.is_empty());
            named = false;
        } else if let (Some(n), true) = (&name, low.starts_with("file")) {
            // `file : C:\App\x.zip->inside.exe`
            let file = value(l).map(|v| v.split("->").next().unwrap_or_default().to_string());
            threats.push((n.clone(), file));
            named = true;
        }
    }
    if let (Some(n), false) = (name, named) {
        threats.push((n, None));
    }
    (!threats.is_empty()).then_some(threats)
}

/// Keeps signer and product of each program (`.exe`), by its SHA-256, and reads those of new ones.
/// A signature Windows can't judge right now is left out and tried again at the next look.
pub fn sign(signed: &mut BTreeMap<String, Signed>, files: &[Traced]) {
    let programs: BTreeMap<&str, &str> = files
        .iter()
        .filter(|f| f.path.to_lowercase().ends_with(".exe"))
        .map(|f| (f.sha256.as_str(), f.path.as_str()))
        .collect();
    signed.retain(|sha, _| programs.contains_key(sha.as_str()));
    let new: BTreeMap<String, &str> = programs
        .iter()
        .filter(|(sha, _)| !signed.contains_key(**sha))
        .map(|(sha, path)| (key(path), *sha))
        .collect();
    let paths: Vec<String> = new.keys().cloned().collect();
    for (path, s) in signatures(&paths) {
        if let Some(sha) = new.get(&key(&path)) {
            signed.insert(sha.to_string(), s);
        }
    }
}

#[cfg(windows)]
fn signatures(paths: &[String]) -> Vec<(String, Signed)> {
    use crate::app_control::windows::{ps_infos, publisher_of};
    paths
        .chunks(200)
        .flat_map(ps_infos)
        .filter_map(|i| {
            let publisher = match i.status.as_deref() {
                Some("Valid") => Some(i.subject.as_deref().and_then(publisher_of)?),
                Some("NotSigned") => None,
                _ => return None,
            };
            let product = i
                .product
                .map(|p| p.trim().to_string())
                .filter(|p| !p.is_empty());
            Some((i.path, Signed { publisher, product }))
        })
        .collect()
}

#[cfg(not(windows))]
fn signatures(_paths: &[String]) -> Vec<(String, Signed)> {
    vec![]
}

/// Same path as Windows sees it.
pub fn key(path: &str) -> String {
    path.replace('/', "\\").to_lowercase()
}

/// Whether the file is a Windows program or library, hashable or not.
fn is_program(path: &str) -> std::io::Result<bool> {
    use std::io::{Seek, SeekFrom};
    let mut f = std::fs::File::open(path)?;
    let mut head = [0u8; 64];
    if f.read_exact(&mut head).is_err() || &head[..2] != b"MZ" {
        return Ok(false);
    }
    let at = u32::from_le_bytes([head[60], head[61], head[62], head[63]]);
    f.seek(SeekFrom::Start(at.into()))?;
    let mut pe = [0u8; 4];
    Ok(f.read_exact(&mut pe).is_ok() && &pe == b"PE\0\0")
}

/// Every program in the folders, sorted by path. Files that look unchanged since `before` keep
/// their hashes. `None`: not all of them could be read, so the result would be incomplete.
/// Links are not followed: what they point to isn't in the folder.
pub fn scan(folders: &[String], before: &[Found]) -> Option<Vec<Found>> {
    let known: BTreeMap<String, &Found> = before.iter().map(|f| (key(&f.file.path), f)).collect();
    let mut todo: Vec<PathBuf> = folders.iter().map(PathBuf::from).collect();
    let mut out: BTreeMap<String, Found> = BTreeMap::new();
    let mut entries = 0;
    while let Some(dir) = todo.pop() {
        for e in std::fs::read_dir(&dir).ok()? {
            let e = e.ok()?;
            entries += 1;
            if entries > MAX_ENTRIES {
                return None;
            }
            let kind = e.file_type().ok()?;
            if kind.is_dir() {
                todo.push(e.path());
            }
            if !kind.is_file() {
                continue;
            }
            let path = e.path().to_string_lossy().to_string();
            let meta = e.metadata().ok()?;
            let modified = meta
                .modified()
                .ok()
                .map(|m| chrono::DateTime::<chrono::Utc>::from(m).timestamp_millis())
                .unwrap_or_default();
            let k = key(&path);
            if let Some(f) = known
                .get(&k)
                .filter(|f| f.size == meta.len() && f.modified == modified)
            {
                out.insert(k, (*f).clone());
            } else if is_program(&path).ok()? {
                out.insert(
                    k,
                    Found {
                        file: hash(&path)?,
                        size: meta.len(),
                        modified,
                        scan: None,
                    },
                );
            }
            if out.len() > MAX_FILES {
                return None;
            }
        }
    }
    Some(out.into_values().collect())
}

/// The files that lay there before and weren't touched since: not what an installer started at
/// that time put there. Empty when nothing was touched at all (the clock was changed meanwhile).
pub fn untouched(found: &[Found], since: DateTime<Utc>) -> BTreeSet<&str> {
    let old: BTreeSet<&str> = found
        .iter()
        .map(|f| f.file.path.as_str())
        .filter(|p| changed(p).is_none_or(|t| t < since))
        .collect();
    if old.len() == found.len() {
        BTreeSet::new()
    } else {
        old
    }
}

/// When the file system last changed the file. Not the time of its last write, which installers
/// and copies set to whatever the original had.
#[cfg(windows)]
fn changed(path: &str) -> Option<DateTime<Utc>> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        FileBasicInfo, GetFileInformationByHandleEx, FILE_BASIC_INFO,
    };
    let f = std::fs::File::open(path).ok()?;
    let mut info: FILE_BASIC_INFO = unsafe { std::mem::zeroed() };
    // SAFETY: the handle is open and `info` has the size given.
    let ok = unsafe {
        GetFileInformationByHandleEx(
            f.as_raw_handle(),
            FileBasicInfo,
            (&raw mut info).cast(),
            std::mem::size_of::<FILE_BASIC_INFO>() as u32,
        )
    };
    // In units of 100 ns since 1601.
    (ok != 0)
        .then(|| DateTime::from_timestamp_micros(info.ChangeTime / 10 - 11_644_473_600_000_000))?
}

#[cfg(not(windows))]
fn changed(path: &str) -> Option<DateTime<Utc>> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(path).ok()?;
    DateTime::from_timestamp(m.ctime(), m.ctime_nsec() as u32)
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// A file Windows would take for a program, different for each `fill`.
    pub fn program(fill: u8) -> Vec<u8> {
        let mut b = vec![fill; 512];
        b[..2].copy_from_slice(b"MZ");
        b[0x3c..0x40].copy_from_slice(&64u32.to_le_bytes());
        b[64..68].copy_from_slice(b"PE\0\0");
        b[88..90].copy_from_slice(&0x20bu16.to_le_bytes());
        // No data directories, so no certificates.
        b[88 + 108..88 + 112].copy_from_slice(&0u32.to_le_bytes());
        b
    }

    #[test]
    fn only_a_clear_answer_of_defender_counts() {
        let clean = "Scan starting...\r\nScan finished.\r\nScanning C:\\A found no threats.\r\n";
        assert_eq!(parse_scan(0, clean), Some(vec![]));
        assert_eq!(parse_scan(2, clean), None);
        assert_eq!(parse_scan(0, ""), None);
        assert_eq!(parse_scan(2, "CmdTool: Failed with hr = 0x800106ba."), None);
        let hit = "Scanning C:\\A found 1 threats.\r\n\
            <===========================LIST OF DETECTED THREATS==========================>\r\n\
            ----------------------------- Threat information ------------------------------\r\n\
            Threat                  : Virus:DOS/EICAR_Test_File\r\n\
            Resources               : 1 total\r\n\
            \x20   file                : C:\\A\\x.zip->x.exe\r\n";
        assert_eq!(
            parse_scan(2, hit),
            Some(vec![(
                "Virus:DOS/EICAR_Test_File".into(),
                Some("C:\\A\\x.zip".into())
            )])
        );
        // A threat without a file counts for every file.
        assert_eq!(
            parse_scan(2, "Threat : X\nResources : 0 total"),
            Some(vec![("X".into(), None)])
        );
    }

    #[test]
    fn finds_programs_below_the_folder_and_what_changed() {
        let dir = std::env::temp_dir().join(format!("mdm-files-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("a.exe"), program(1)).unwrap();
        std::fs::write(dir.join("sub/b.dll"), program(2)).unwrap();
        std::fs::write(dir.join("readme.txt"), "MZ is how programs start").unwrap();
        let folders = [dir.to_string_lossy().to_string()];
        let first = scan(&folders, &[]).unwrap();
        assert_eq!(first.len(), 2);
        assert_eq!(scan(&folders, &first).unwrap(), first);

        let mut longer = program(3);
        longer.push(0);
        std::fs::write(dir.join("a.exe"), longer).unwrap();
        std::fs::write(dir.join("c.dat"), program(4)).unwrap();
        let next = scan(&folders, &first).unwrap();
        let new = next
            .iter()
            .filter(|f| !first.iter().any(|o| o.file == f.file))
            .count();
        assert_eq!((next.len(), new), (3, 2));
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(
            scan(&folders, &first),
            None,
            "a missing folder says nothing"
        );
    }
}
