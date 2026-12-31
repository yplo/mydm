// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Apps without an installer: zip files and single programs, for `windows.archive_app@1`
//! (docs/design/archive-apps-and-script-packages.md, "Reading the feeds"). A feed says which
//! programs and shortcuts there are ([`ArchivePlan`]); [`settle`] compares that with the file.
//! What an archive may contain is decided in `mdm_core::archive_app`.

use crate::{FeedError, Result};
use mdm_core::archive_app::{self, Command, Kind, Shortcut};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::Path;

/// What a feed says about an archive. Paths are from the top of the file, with `/`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ArchivePlan {
    pub kind: Kind,
    /// The folder that holds the app; not given: the one everything lies in, if there is one.
    pub root: Option<String>,
    pub commands: Vec<Command>,
    pub shortcuts: Vec<Shortcut>,
    /// Chocolatey: every program of the archive can be started by name, except `hidden` ones and
    /// those with a `<program>.exe.ignore` beside them.
    pub every_program: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub hidden: Vec<String>,
    /// The programs commands and shortcuts name, as found in the file, below the root: for the
    /// console and to notice a changed signer.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub programs: Vec<Program>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Program {
    pub path: String,
    /// Who signed it (the certificate's name), when it is signed and unchanged.
    pub signer: Option<String>,
}

/// The plan as the setting needs it: paths below `root`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Settled {
    pub root: String,
    pub commands: Vec<Command>,
    pub shortcuts: Vec<Shortcut>,
    /// Steps left out, for the admin to know.
    pub dropped: Vec<String>,
}

/// A program's name without folder and `.exe`.
pub fn stem(path: &str) -> &str {
    let name = path.rsplit(['/', '\\']).next().unwrap_or(path);
    match name.get(name.len().saturating_sub(4)..) {
        Some(e) if e.eq_ignore_ascii_case(".exe") => &name[..name.len() - 4],
        _ => name,
    }
}

fn is_exe(p: &str) -> bool {
    p.to_ascii_lowercase().ends_with(".exe")
}

/// Commands and shortcuts against the files the archive really holds.
pub fn settle(plan: &ArchivePlan, files: &[String]) -> std::result::Result<Settled, String> {
    let root = plan
        .root
        .clone()
        .unwrap_or_else(|| archive_app::common_root(files));
    // As the archive writes it; Windows doesn't tell capitals apart.
    let find = |p: &str| -> std::result::Result<String, String> {
        let f = files
            .iter()
            .find(|f| f.eq_ignore_ascii_case(p))
            .ok_or_else(|| format!("the archive has no file {p:?}"))?;
        archive_app::below(f, &root)
            .map(str::to_string)
            .ok_or_else(|| format!("{f:?} lies outside the app's folder {root:?}"))
    };
    let mut out = Settled {
        root: root.clone(),
        ..Default::default()
    };
    for c in &plan.commands {
        out.commands.push(Command {
            path: find(&c.path)?,
            name: c.name.clone(),
        });
    }
    for s in &plan.shortcuts {
        out.shortcuts.push(Shortcut {
            path: find(&s.path)?,
            ..s.clone()
        });
    }
    let beside = |p: &str, what: &str| {
        files
            .iter()
            .any(|f| f.eq_ignore_ascii_case(&format!("{p}{what}")))
    };
    if plan.every_program {
        for f in files.iter().filter(|f| is_exe(f)) {
            let Some(path) = archive_app::below(f, &root) else {
                continue;
            };
            if beside(f, ".gui") && !out.shortcuts.iter().any(|s| s.path == path) {
                out.shortcuts.push(Shortcut {
                    path: path.to_string(),
                    name: stem(f).to_string(),
                    args: String::new(),
                });
            }
            let hidden = plan.hidden.iter().any(|h| h.eq_ignore_ascii_case(f));
            if hidden || beside(f, ".ignore") || out.commands.iter().any(|c| c.path == path) {
                continue;
            }
            out.commands.push(Command {
                path: path.to_string(),
                name: stem(f).to_string(),
            });
        }
    }
    free_names(&mut out, files);
    at_most(&mut out)?;
    if out.commands.is_empty() && out.shortcuts.is_empty() {
        return Err("no program to start was found in the archive".into());
    }
    Ok(out)
}

/// A command's name may be another file of the archive: Sysinternals Suite has `procexp.exe` beside
/// `procexp64.exe`, which winget calls `procexp`. No link can take that file's place, so the
/// program keeps the name it has.
fn free_names(out: &mut Settled, files: &[String]) {
    let there: BTreeSet<String> = files
        .iter()
        .filter_map(|f| archive_app::below(f, &out.root))
        .map(str::to_lowercase)
        .collect();
    let mut kept = 0;
    for c in &mut out.commands {
        let link = c.link().to_lowercase();
        if link != c.path.to_lowercase() && there.contains(&link) {
            c.name = stem(&c.path).to_string();
            kept += 1;
        }
    }
    if kept > 0 {
        let mut seen = BTreeSet::new();
        out.commands
            .retain(|c| seen.insert((c.path.to_lowercase(), c.name.to_lowercase())));
        out.dropped.push(format!(
            "{kept} programs keep their own names: the archive has another file with the name the feed gives them"
        ));
    }
}

/// At most [`archive_app::MAX_COMMANDS`] commands, which every agent checks. Everything in a folder
/// on `PATH` can be started by its file's name anyway; the list is for other names, for what is
/// shown and for names two apps would share. So one program of each folder and those with another
/// name than their file go first.
fn at_most(out: &mut Settled) -> std::result::Result<(), String> {
    let max = archive_app::MAX_COMMANDS;
    if out.commands.len() <= max {
        return Ok(());
    }
    let mut folders = BTreeSet::new();
    let rank: Vec<u8> = out
        .commands
        .iter()
        .map(|c| {
            if folders.insert(archive_app::parent(&c.path).to_lowercase()) {
                0
            } else if c.link().to_lowercase() != c.path.to_lowercase() {
                1
            } else {
                2
            }
        })
        .collect();
    if folders.len() > archive_app::MAX_PATH_FOLDERS {
        return Err(format!(
            "more than {max} programs in more than {} folders",
            archive_app::MAX_PATH_FOLDERS
        ));
    }
    let mut order: Vec<usize> = (0..rank.len()).collect();
    order.sort_by_key(|i| rank[*i]);
    let keep: BTreeSet<usize> = order.into_iter().take(max).collect();
    let mut i = 0;
    let all = out.commands.len();
    out.commands.retain(|_| {
        i += 1;
        keep.contains(&(i - 1))
    });
    out.dropped.push(format!(
        "{} more programs lie in the same folder and can be started by their files' names too",
        all - max
    ));
    Ok(())
}

/// The files of a zip, after the check every archive passes.
pub fn files(zip: &Path) -> std::result::Result<Vec<String>, String> {
    let f = std::fs::File::open(zip).map_err(|e| e.to_string())?;
    Ok(archive_app::list(std::io::BufReader::new(f))?
        .into_iter()
        .map(|f| f.path)
        .collect())
}

/// One file of a zip, written to `to`, at most `max` bytes whatever the zip claims.
pub fn take_file(
    zip: &Path,
    name: &str,
    max: u64,
    to: std::path::PathBuf,
) -> Result<crate::fetch::Spooled> {
    let parse = |e: String| FeedError::Parse(e);
    let mut f = std::io::BufReader::new(std::fs::File::open(zip)?);
    let at = archive_app::list(&mut f)
        .map_err(parse)?
        .into_iter()
        .find(|l| l.path.eq_ignore_ascii_case(name))
        .ok_or_else(|| FeedError::NotFound(format!("{name} in the zip")))?;
    let mut z = ::zip::ZipArchive::new(f).map_err(|e| parse(e.to_string()))?;
    let entry = z.by_index(at.index).map_err(|e| parse(e.to_string()))?;
    crate::fetch::spool_reader(entry, max, to)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn files(f: &[&str]) -> Vec<String> {
        f.iter().map(|s| s.to_string()).collect()
    }

    fn command(path: &str, name: &str) -> Command {
        Command {
            path: path.into(),
            name: name.into(),
        }
    }

    #[test]
    fn named_programs_lose_the_common_folder() {
        let p = ArchivePlan {
            commands: vec![command("rg-15/RG.exe", "rg")],
            ..Default::default()
        };
        let s = settle(&p, &files(&["rg-15/rg.exe", "rg-15/doc/x"])).unwrap();
        assert_eq!(s.root, "rg-15");
        assert_eq!(s.commands, [command("rg.exe", "rg")]);
        assert!(settle(&p, &files(&["rg-16/rg.exe"])).is_err());
    }

    /// Sysinternals Suite (winget, 2026-12-15): 76 commands, most of them named like the 32-bit
    /// program that lies beside the 64-bit one. No agent takes more than 32 commands or a link in
    /// a file's place, so the suite could be approved but never installed.
    #[test]
    fn a_suite_of_many_programs_fits_every_agent() {
        let mut have = vec!["readme.txt".to_string()];
        let mut plan = ArchivePlan::default();
        for i in 0..72 {
            have.push(format!("Tool{i}.exe"));
            have.push(format!("tool{i}64.exe"));
            plan.commands
                .push(command(&format!("tool{i}64.exe"), &format!("tool{i}")));
        }
        have.push("RDC-x64.exe".into());
        plan.commands.push(command("RDC-x64.exe", "RDCMan"));
        let s = settle(&plan, &have).unwrap();
        assert_eq!(s.commands.len(), archive_app::MAX_COMMANDS);
        assert_eq!(s.commands[0], command("tool064.exe", "tool064"));
        assert!(s.commands.contains(&command("RDC-x64.exe", "RDCMan")));
        assert_eq!(s.dropped.len(), 2, "{:?}", s.dropped);
        let spec = archive_app::Spec::parse(&serde_json::json!({
            "name": "Suite", "version": "2026-12-15", "folder": "suite", "kind": "zip",
            "root": s.root, "commands": s.commands,
        }))
        .unwrap();
        spec.check_against(&have.into_iter().collect()).unwrap();
        // Programs in more folders than `PATH` takes stay in review.
        let many: Vec<String> = (0..40).map(|i| format!("d{}/p{i}.exe", i % 5)).collect();
        let all = ArchivePlan {
            every_program: true,
            ..Default::default()
        };
        assert!(settle(&all, &many).is_err());
    }

    /// The real package: `MDM_SYSINTERNALS_ZIP=<SysinternalsSuite.zip>` and its winget manifest in
    /// `MDM_SYSINTERNALS_YAML`.
    #[test]
    #[ignore = "needs the downloaded package"]
    fn the_real_sysinternals_suite() {
        let var = |n: &str| std::env::var(n).unwrap();
        let have = super::files(Path::new(&var("MDM_SYSINTERNALS_ZIP"))).unwrap();
        let yaml = std::fs::read_to_string(var("MDM_SYSINTERNALS_YAML")).unwrap();
        let m = crate::winget::parse_yaml(&yaml).unwrap();
        let mut review = vec![];
        let p = crate::winget::plan(
            &crate::winget::installers(&m),
            &Default::default(),
            &mut review,
        )
        .unwrap();
        let s = settle(&p.archive.unwrap(), &have).unwrap();
        let v = serde_json::json!({
            "name": "Sysinternals Suite", "version": "2026-12-15", "action": "install",
            "folder": "microsoft-sysinternals-suite", "kind": "zip",
            "root": s.root, "commands": s.commands, "shortcuts": s.shortcuts,
        });
        println!("{v:#}\n{:?}\n{review:?}", s.dropped);
        let spec = archive_app::Spec::parse(&v).unwrap();
        // As the agent unpacks and checks it.
        let f = std::io::BufReader::new(std::fs::File::open(var("MDM_SYSINTERNALS_ZIP")).unwrap());
        let written =
            archive_app::unpack(f, &spec.root, None, &mut |_| Ok(Box::new(std::io::sink())))
                .unwrap();
        assert_eq!(written.len(), have.len());
        spec.check_against(&written.into_iter().map(|w| w.path).collect())
            .unwrap();
    }

    #[test]
    fn chocolatey_takes_every_program_but_the_ignored() {
        let p = ArchivePlan {
            root: Some("tools".into()),
            every_program: true,
            hidden: vec!["tools/hidden.exe".into()],
            ..Default::default()
        };
        let s = settle(
            &p,
            &files(&[
                "x.nuspec",
                "tools/a.exe",
                "tools/b.exe",
                "tools/b.exe.ignore",
                "tools/w.EXE",
                "tools/w.exe.gui",
                "tools/hidden.exe",
            ]),
        )
        .unwrap();
        assert_eq!(s.commands, [command("a.exe", "a"), command("w.EXE", "w")]);
        assert_eq!(s.shortcuts.len(), 1);
        assert_eq!(s.shortcuts[0].name, "w");
        let many: Vec<String> = (0..40).map(|i| format!("tools/p{i}.exe")).collect();
        let s = settle(&p, &many).unwrap();
        assert_eq!((s.commands.len(), s.dropped.len()), (32, 1));
        assert!(settle(&p, &files(&["tools/readme.txt"])).is_err());
    }
}
