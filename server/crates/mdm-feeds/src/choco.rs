// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Chocolatey packages: read a `.nupkg`, and turn its `tools/chocolateyInstall.ps1` into one
//! silent installer (PLAN.md, "Chocolatey stays invisible to devices and users").
//!
//! The script is **parsed, never run**. Only a small, common shape converts:
//!
//! - string assignments (`$url = '…'`, `"…$version…"` with known variables), `$toolsDir` from
//!   `Split-Path … $MyInvocation.MyCommand.Definition` or `$PSScriptRoot`, `Join-Path`;
//! - one hashtable of package arguments (`$packageArgs = @{ … }`);
//! - one `Install-ChocolateyPackage` (download) or `Install-ChocolateyInstallPackage` (file in
//!   the package) call, with named, positional or splatted (`@packageArgs`) arguments;
//! - `Write-Host`/`Write-Verbose`/`Write-Output`/`Write-Warning`/`Write-Debug` and
//!   `Remove-Item` of files under `$toolsDir` (clean-up), which are ignored.
//!
//! Zip files (`Install-ChocolateyZipPackage`, `Get-ChocolateyUnzip`) and packages that carry their
//! programs become an archive app ([`crate::archive`]). There every step counts: one that isn't a
//! shortcut, a command, a `.ignore`/`.gui` marker or a clean-up sends the version to review.
//!
//! Anything else (conditions, loops, other commands, package parameters, extensions' helper
//! functions) sends the version to manual review with the
//! reason, and the console shows the script.

use crate::archive::ArchivePlan;
use crate::{Checksum, FeedError, Format, InstallerPlan, Resolved, Result};
use mdm_core::archive_app::{Command, Shortcut};
use std::collections::HashMap;
use std::io::Read;

const MAX_SCRIPT: u64 = 256 * 1024;

/// What the `.nuspec` says.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Nuspec {
    pub id: String,
    pub version: String,
    pub title: Option<String>,
    pub authors: Option<String>,
    pub summary: Option<String>,
    pub description: Option<String>,
    pub icon_url: Option<String>,
    /// An icon inside the package (`<icon>images\icon.png</icon>`, NuGet 5.3+).
    pub icon_file: Option<String>,
    pub project_url: Option<String>,
    /// `(id, version range)`.
    pub dependencies: Vec<(String, Option<String>)>,
}

pub fn parse_nuspec(xml: &str) -> Result<Nuspec> {
    let doc =
        roxmltree::Document::parse(xml).map_err(|e| FeedError::Parse(format!("nuspec: {e}")))?;
    let meta = doc
        .descendants()
        .find(|n| n.tag_name().name() == "metadata")
        .ok_or_else(|| FeedError::Parse("nuspec without metadata".into()))?;
    let text = |name: &str| {
        meta.children()
            .find(|n| n.tag_name().name() == name)
            .and_then(|n| n.text())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };
    let dependencies = meta
        .descendants()
        .filter(|n| n.tag_name().name() == "dependency")
        .filter_map(|n| {
            Some((
                n.attribute("id")?.to_string(),
                n.attribute("version").map(str::to_string),
            ))
        })
        .collect();
    Ok(Nuspec {
        id: text("id").unwrap_or_default(),
        version: text("version").unwrap_or_default(),
        title: text("title"),
        authors: text("authors"),
        summary: text("summary"),
        description: text("description"),
        icon_url: text("iconUrl"),
        icon_file: text("icon").map(|p| p.replace('\\', "/")),
        project_url: text("projectUrl"),
        dependencies,
    })
}

/// A `.nupkg` opened for conversion.
pub struct Package<R = std::io::Cursor<Vec<u8>>> {
    pub nuspec: Nuspec,
    pub script: Option<String>,
    /// Zip entry names, for embedded installers.
    pub files: Vec<String>,
    zip: zip::ZipArchive<R>,
}

impl Package {
    pub fn open(bytes: Vec<u8>) -> Result<Package> {
        Package::from_reader(std::io::Cursor::new(bytes))
    }
}

impl Package<std::fs::File> {
    /// A `.nupkg` spooled to disk, read without loading it into memory.
    pub fn open_file(path: &std::path::Path) -> Result<Package<std::fs::File>> {
        let f = std::fs::File::open(path).map_err(|e| FeedError::Parse(e.to_string()))?;
        Package::from_reader(f)
    }
}

impl<R: std::io::Read + std::io::Seek> Package<R> {
    pub fn from_reader(r: R) -> Result<Package<R>> {
        let mut zip =
            zip::ZipArchive::new(r).map_err(|e| FeedError::Parse(format!("not a .nupkg: {e}")))?;
        let files: Vec<String> = zip.file_names().map(str::to_string).collect();
        let read = |zip: &mut zip::ZipArchive<_>, name: &str| -> Result<String> {
            let f = zip
                .by_name(name)
                .map_err(|e| FeedError::Parse(e.to_string()))?;
            let mut s = Vec::new();
            f.take(MAX_SCRIPT)
                .read_to_end(&mut s)
                .map_err(|e| FeedError::Parse(e.to_string()))?;
            let s = String::from_utf8_lossy(&s)
                .trim_start_matches('\u{feff}')
                .to_string();
            Ok(s)
        };
        let spec_name = files
            .iter()
            .find(|f| !f.contains('/') && f.to_ascii_lowercase().ends_with(".nuspec"))
            .cloned()
            .ok_or_else(|| FeedError::Parse(".nupkg has no .nuspec".into()))?;
        let nuspec = parse_nuspec(&read(&mut zip, &spec_name)?)?;
        let script = match files
            .iter()
            .find(|f| f.eq_ignore_ascii_case("tools/chocolateyInstall.ps1"))
            .cloned()
        {
            Some(n) => Some(read(&mut zip, &n)?),
            None => None,
        };
        Ok(Package {
            nuspec,
            script,
            files,
            zip,
        })
    }

    /// Bytes of a small file in the package (an icon), capped at `max` bytes.
    pub fn file(&mut self, name: &str, max: u64) -> Result<Vec<u8>> {
        let real = self.entry(name)?;
        let f = self
            .zip
            .by_name(&real)
            .map_err(|e| FeedError::Parse(e.to_string()))?;
        if f.size() > max {
            return Err(FeedError::TooLarge(max));
        }
        let mut out = Vec::with_capacity(f.size() as usize);
        f.take(max)
            .read_to_end(&mut out)
            .map_err(|e| FeedError::Parse(e.to_string()))?;
        Ok(out)
    }

    /// An embedded installer, decompressed into the file `path` (never into memory), at most
    /// `max` bytes whatever the zip header claims.
    pub fn spool_file(
        &mut self,
        name: &str,
        max: u64,
        path: std::path::PathBuf,
    ) -> Result<crate::fetch::Spooled> {
        let real = self.entry(name)?;
        let f = self
            .zip
            .by_name(&real)
            .map_err(|e| FeedError::Parse(e.to_string()))?;
        if f.size() > max {
            return Err(FeedError::TooLarge(max));
        }
        crate::fetch::spool_reader(f, max, path)
    }

    fn entry(&self, name: &str) -> Result<String> {
        self.files
            .iter()
            .find(|f| f.eq_ignore_ascii_case(name))
            .cloned()
            .ok_or_else(|| FeedError::NotFound(name.into()))
    }
}

// ---------- script parsing ----------

#[derive(Debug, Clone, PartialEq)]
enum Val {
    Str(String),
    Table(HashMap<String, Option<String>>),
    /// Assigned from something this parser doesn't evaluate.
    Unknown,
}

/// Start of the review note for an installer URL that isn't HTTPS (staging lifts it for a lab
/// feed on the loopback address, whose installers come from the same host).
pub const INSECURE_URL: &str = "installer URL isn't HTTPS: ";

const TOOLS: &str = "\u{1}tools";
/// Stands in for a value the parser couldn't resolve inside a string (`$env:TEMP`).
const UNRESOLVED: char = '\u{2}';

fn resolved(v: Option<String>) -> Option<String> {
    v.filter(|s| !s.contains(UNRESOLVED))
}

fn strip_comments(src: &str) -> String {
    let mut out = String::new();
    let mut chars = src.chars().peekable();
    let (mut sq, mut dq) = (false, false);
    while let Some(c) = chars.next() {
        if !sq && !dq && c == '<' && chars.peek() == Some(&'#') {
            // Block comment.
            let mut prev = ' ';
            for d in chars.by_ref() {
                if prev == '#' && d == '>' {
                    break;
                }
                prev = d;
            }
            continue;
        }
        if !sq && !dq && c == '#' {
            for d in chars.by_ref() {
                if d == '\n' {
                    out.push('\n');
                    break;
                }
            }
            continue;
        }
        match c {
            '\'' if !dq => sq = !sq,
            '"' if !sq => dq = !dq,
            _ => {}
        }
        out.push(c);
    }
    out
}

/// Split into statements at newlines and `;` outside quotes, brackets and braces; a trailing
/// backtick continues the line.
fn statements(src: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let (mut sq, mut dq, mut depth) = (false, false, 0i32);
    let mut prev = ' ';
    for c in src.chars() {
        match c {
            '\'' if !dq => sq = !sq,
            '"' if !sq && prev != '`' => dq = !dq,
            '{' | '(' if !sq && !dq => depth += 1,
            '}' | ')' if !sq && !dq => depth -= 1,
            _ => {}
        }
        if (c == '\n' || c == ';') && !sq && !dq && depth <= 0 {
            if prev == '`' {
                cur.pop();
                cur.push(' ');
            } else {
                if !cur.trim().is_empty() {
                    out.push(cur.trim().to_string());
                }
                cur.clear();
            }
        } else if c != '\r' {
            cur.push(c);
        }
        if c != '\r' {
            prev = c;
        }
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_string());
    }
    out
}

/// `statements` with an `else`/`elseif` on its own line joined to its `if`.
fn joined_statements(src: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for st in statements(src) {
        let l = st.to_ascii_lowercase();
        if (l.starts_with("else") || l.starts_with("elseif")) && !out.is_empty() {
            let last = out.last_mut().unwrap();
            last.push(' ');
            last.push_str(&st);
        } else {
            out.push(st);
        }
    }
    out
}

/// Split a command line into tokens, keeping quoted strings and `@{…}`/`(…)` groups whole.
fn tokens(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let (mut sq, mut dq, mut depth) = (false, false, 0i32);
    for c in s.chars() {
        match c {
            '\'' if !dq => sq = !sq,
            '"' if !sq => dq = !dq,
            '{' | '(' if !sq && !dq => depth += 1,
            '}' | ')' if !sq && !dq => depth -= 1,
            _ => {}
        }
        if c.is_whitespace() && !sq && !dq && depth <= 0 {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(c);
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

struct Ctx {
    vars: HashMap<String, Val>,
    /// Files in the package, for `Get-Item $toolsDir\*_x64.exe`.
    files: Vec<String>,
}

impl Ctx {
    fn var(&self, name: &str) -> Option<String> {
        match self.vars.get(&name.to_ascii_lowercase())? {
            Val::Str(s) => Some(s.clone()),
            _ => None,
        }
    }

    /// Expand `$var`, `${var}`, `$env:X` and `$(...)` (only known forms) in a double-quoted
    /// string. `None` if something can't be resolved.
    fn interpolate(&self, s: &str) -> Option<String> {
        let mut out = String::new();
        let b: Vec<char> = s.chars().collect();
        let mut i = 0;
        while i < b.len() {
            let c = b[i];
            if c == '`' && i + 1 < b.len() {
                out.push(match b[i + 1] {
                    'n' => '\n',
                    't' => '\t',
                    x => x,
                });
                i += 2;
                continue;
            }
            if c == '$' && i + 1 < b.len() {
                if b[i + 1] == '(' {
                    let mut depth = 0;
                    let mut j = i + 1;
                    while j < b.len() {
                        if b[j] == '(' {
                            depth += 1;
                        } else if b[j] == ')' {
                            depth -= 1;
                            if depth == 0 {
                                break;
                            }
                        }
                        j += 1;
                    }
                    let inner: String = b[i + 2..j.min(b.len())].iter().collect();
                    match self.expr(inner.trim()) {
                        Some(v) => out.push_str(&v),
                        None => out.push(UNRESOLVED),
                    }
                    i = j + 1;
                    continue;
                }
                let (name, next) = if b[i + 1] == '{' {
                    let end = b[i + 2..].iter().position(|&x| x == '}')? + i + 2;
                    (b[i + 2..end].iter().collect::<String>(), end + 1)
                } else {
                    let mut j = i + 1;
                    while j < b.len() && (b[j].is_alphanumeric() || b[j] == '_' || b[j] == ':') {
                        j += 1;
                    }
                    (b[i + 1..j].iter().collect::<String>(), j)
                };
                if name.is_empty() {
                    out.push('$');
                    i += 1;
                    continue;
                }
                match self.var(&name) {
                    Some(v) => out.push_str(&v),
                    None => out.push(UNRESOLVED),
                }
                i = next;
                continue;
            }
            out.push(c);
            i += 1;
        }
        Some(out)
    }

    /// Evaluate a value: quoted strings, variables, `Join-Path a b`, `Split-Path` of the
    /// script, `$PSScriptRoot`.
    fn expr(&self, e: &str) -> Option<String> {
        let e = e.trim();
        let e = e
            .strip_prefix('(')
            .and_then(|x| x.strip_suffix(')'))
            .map(str::trim)
            .unwrap_or(e);
        if e.len() >= 2 && e.starts_with('\'') && e.ends_with('\'') {
            return Some(e[1..e.len() - 1].replace("''", "'"));
        }
        if e.len() >= 2 && e.starts_with('"') && e.ends_with('"') {
            return self.interpolate(&e[1..e.len() - 1]);
        }
        let lower = e.to_ascii_lowercase();
        if lower.starts_with("split-path") && lower.contains("$myinvocation.mycommand.definition") {
            return Some(TOOLS.into());
        }
        if lower == "$psscriptroot" {
            return Some(TOOLS.into());
        }
        if lower.starts_with("get-item") || lower.starts_with("get-childitem") {
            let t = tokens(e);
            let arg = t[1..].iter().find(|x| !x.starts_with('-'))?;
            let pattern = resolved(self.expr(arg).or_else(|| self.interpolate(arg)))?;
            return self.glob(&pattern);
        }
        if lower.starts_with("join-path") {
            let t = tokens(e);
            let args: Vec<&String> = t[1..].iter().filter(|x| !x.starts_with('-')).collect();
            if args.len() == 2 {
                // A folder only the PC knows (`$env:ProgramData`) still leaves the name readable.
                let dir = self.expr(args[0]).unwrap_or(UNRESOLVED.to_string());
                return Some(format!("{dir}\\{}", self.expr(args[1])?));
            }
            return None;
        }
        if let Some(name) = e.strip_prefix('$') {
            if name
                .chars()
                .all(|c| c.is_alphanumeric() || c == '_' || c == ':')
            {
                return self.var(name);
            }
        }
        // Bare words as positional values (`exe`, `/S`).
        if !e.is_empty() && !e.contains(['$', '(', ')', '|', '{', '}', '@']) {
            return Some(e.to_string());
        }
        None
    }

    /// The one package file matching a `$toolsDir\name*.exe` pattern.
    fn glob(&self, pattern: &str) -> Option<String> {
        let rest = pattern.strip_prefix(TOOLS)?.trim_start_matches(['\\', '/']);
        let want = format!("tools/{}", rest.replace('\\', "/")).to_ascii_lowercase();
        let (pre, post) = want.split_once('*').unwrap_or((want.as_str(), ""));
        if post.contains('*') {
            return None;
        }
        let hits: Vec<&String> = self
            .files
            .iter()
            .filter(|f| {
                let l = f.to_ascii_lowercase();
                l.len() >= pre.len() + post.len() && l.starts_with(pre) && l.ends_with(post)
            })
            .collect();
        match hits.as_slice() {
            [one] => Some(format!(
                "{TOOLS}\\{}",
                one["tools/".len()..].replace('/', "\\")
            )),
            _ => None,
        }
    }

    fn table(&self, body: &str) -> HashMap<String, Option<String>> {
        let inner = body.trim().trim_start_matches('@').trim();
        let inner = inner
            .strip_prefix('{')
            .and_then(|x| x.strip_suffix('}'))
            .unwrap_or(inner);
        let mut m = HashMap::new();
        for st in statements(inner) {
            if let Some((k, v)) = st.split_once('=') {
                let k = k.trim().trim_matches(['\'', '"']).to_ascii_lowercase();
                m.insert(k, self.expr(v.trim()));
            }
        }
        m
    }
}

/// A recognised install call.
#[derive(Debug, Default)]
struct Call {
    download: bool,
    /// A zip is unpacked rather than an installer run.
    unzip: bool,
    args: HashMap<String, Option<String>>,
}

/// What a script does for an archive besides unpacking it. Paths as the script has them.
#[derive(Debug, Default)]
struct Extras {
    commands: Vec<Command>,
    shortcuts: Vec<Shortcut>,
    hidden: Vec<String>,
    gui: Vec<String>,
    /// The steps taken, for an installer that does its own work.
    taken: Vec<String>,
}

const SHORTCUT_POS: &[&str] = &[
    "shortcutfilepath",
    "targetpath",
    "workingdirectory",
    "arguments",
];
const BINFILE_POS: &[&str] = &["name", "path"];
const PATH_POS: &[&str] = &["pathtoinstall", "pathtype"];
const FILE_POS: &[&str] = &["path", "value"];

/// The arguments of a simple command line; `None` when a table can't be read.
fn arguments(
    cx: &Ctx,
    t: &[String],
    pos: &[&str],
) -> std::result::Result<HashMap<String, Option<String>>, String> {
    let mut args: HashMap<String, Option<String>> = HashMap::new();
    let mut i = 1;
    let mut p = 0;
    while i < t.len() {
        let tok = &t[i];
        if let Some(name) = tok.strip_prefix('@') {
            match cx.vars.get(&name.to_ascii_lowercase()) {
                Some(Val::Table(m)) => {
                    for (k, v) in m {
                        args.insert(canonical_param(k), v.clone());
                    }
                }
                _ => return Err(format!("arguments from @{name} can't be read")),
            }
            i += 1;
        } else if let Some(name) = tok.strip_prefix('-') {
            let v = t.get(i + 1).filter(|v| !v.starts_with('-') || v.len() == 1);
            args.insert(canonical_param(name), v.and_then(|v| cx.expr(v)));
            i += if v.is_some() { 2 } else { 1 };
        } else {
            if let Some(name) = pos.get(p) {
                args.insert((*name).into(), cx.expr(tok));
            }
            p += 1;
            i += 1;
        }
    }
    Ok(args)
}

impl Extras {
    /// Takes one statement of the script; false: not something an archive app can do.
    fn step(&mut self, cx: &Ctx, st: &str) -> bool {
        // `… | Out-Null` and `$x = …` around a step change nothing.
        let st = st.trim();
        let st = match st.rsplit_once('|') {
            Some((a, b)) if b.trim().eq_ignore_ascii_case("out-null") => a,
            _ => st,
        };
        let t = tokens(st);
        let Some(cmd) = t.first().map(|c| c.to_ascii_lowercase()) else {
            return true;
        };
        let args = |pos: &[&str]| arguments(cx, &t, pos).unwrap_or_default();
        let known = |a: &HashMap<String, Option<String>>, k: &str| {
            resolved(a.get(k).cloned().flatten()).filter(|v| v.starts_with(TOOLS))
        };
        match cmd.as_str() {
            "install-chocolateyshortcut" => {
                let a = args(SHORTCUT_POS);
                let name = a.get("shortcutfilepath").cloned().flatten().and_then(|p| {
                    let n = p.rsplit(['\\', '/']).next()?.to_string();
                    let n = n.get(..n.len().checked_sub(4)?).filter(|_| {
                        n.to_ascii_lowercase().ends_with(".lnk") && !n.contains(UNRESOLVED)
                    })?;
                    Some(n.to_string())
                });
                let arguments = match a.get("arguments") {
                    None => Some(String::new()),
                    Some(v) => resolved(v.clone()),
                };
                match (name, known(&a, "targetpath"), arguments) {
                    (Some(name), Some(path), Some(args)) if !a.contains_key("runasadmin") => {
                        // The same entry on the desktop and in the Start menu is one entry.
                        if !self
                            .shortcuts
                            .iter()
                            .any(|s| s.name == name && s.path == path)
                        {
                            self.shortcuts.push(Shortcut { path, name, args });
                        }
                        true
                    }
                    _ => false,
                }
            }
            "install-binfile" | "generate-binfile" => {
                let a = args(BINFILE_POS);
                match (
                    resolved(a.get("name").cloned().flatten()),
                    known(&a, "path"),
                ) {
                    (Some(name), Some(path)) => {
                        let name = crate::archive::stem(&name).to_string();
                        self.commands.push(Command { path, name });
                        true
                    }
                    _ => false,
                }
            }
            // The folder of an app's programs is on PATH anyway.
            "install-chocolateypath" => known(&args(PATH_POS), "pathtoinstall").is_some(),
            "new-item" | "set-content" | "out-file" => {
                let Some(p) = known(&args(FILE_POS), "path") else {
                    return false;
                };
                let l = p.to_ascii_lowercase();
                if l.ends_with(".exe.ignore") {
                    self.hidden.push(p[..p.len() - 7].to_string());
                } else if l.ends_with(".exe.gui") {
                    self.gui.push(p[..p.len() - 4].to_string());
                } else {
                    return false;
                }
                true
            }
            "remove-item" => known(&args(FILE_POS), "path").is_some_and(|p| {
                let l = p.to_ascii_lowercase();
                [".zip", ".7z", ".txt", ".nupkg"]
                    .iter()
                    .any(|e| l.ends_with(e))
            }),
            _ => false,
        }
    }
}

const INSTALL_PKG_POS: &[&str] = &["packagename", "filetype", "silentargs", "url", "url64bit"];
const ZIP_POS: &[&str] = &[
    "packagename",
    "url",
    "unziplocation",
    "url64bit",
    "specificfolder",
];
const UNZIP_POS: &[&str] = &["file", "unziplocation", "specificfolder", "packagename"];
const INSTALL_FILE_POS: &[&str] = &["packagename", "filetype", "silentargs", "file"];
const IGNORED: &[&str] = &[
    "write-host",
    "write-verbose",
    "write-output",
    "write-warning",
    "write-debug",
];

fn canonical_param(p: &str) -> String {
    match p.to_ascii_lowercase().as_str() {
        "url64" => "url64bit".into(),
        "checksumtype64bit" => "checksumtype64".into(),
        "checksum64bit" => "checksum64".into(),
        "silentargs64" => "silentargs".into(),
        "filefullpath" => "file".into(),
        "filefullpath64" => "file64".into(),
        "destination" => "unziplocation".into(),
        other => other.into(),
    }
}

/// One statement shortened for a note.
fn short(st: &str) -> String {
    let one: String = st.split_whitespace().collect::<Vec<_>>().join(" ");
    if one.chars().count() > 100 {
        format!("{}…", one.chars().take(100).collect::<String>())
    } else {
        one
    }
}

/// Whether an `if` condition tests for a 64-bit system (the then-branch is the 64-bit one).
fn is_arch_test(cond: &str) -> bool {
    let c = cond.to_ascii_lowercase().replace(' ', "");
    c.contains("get-osarchitecturewidth64")
        || c.contains("get-processorbits64")
        || c.contains("[environment]::is64bitoperatingsystem")
}

/// Split `if (cond) { a } else { b }` into its three parts.
fn split_if(e: &str) -> Option<(String, String, String)> {
    let rest = e.trim().strip_prefix("if")?.trim_start();
    let mut depth = 0;
    let mut parts: Vec<String> = Vec::new();
    let mut cur = String::new();
    for c in rest.chars() {
        match c {
            '(' | '{' => {
                depth += 1;
                if depth == 1 {
                    cur.clear();
                    continue;
                }
            }
            ')' | '}' => {
                depth -= 1;
                if depth == 0 {
                    parts.push(std::mem::take(&mut cur));
                    continue;
                }
            }
            _ => {}
        }
        if depth > 0 {
            cur.push(c);
        }
    }
    if parts.len() == 3 && rest.to_ascii_lowercase().contains("else") {
        Some((parts[0].clone(), parts[1].clone(), parts[2].clone()))
    } else {
        None
    }
}

fn is_message(s: &str) -> bool {
    let l = s.trim_start().to_ascii_lowercase();
    IGNORED.iter().any(|c| l.starts_with(c))
}

/// `package` is its ID and version, which scripts ask Chocolatey for.
fn parse_script(
    script: &str,
    (id, version): (&str, &str),
    files: &[String],
    arch64: bool,
    review: &mut Vec<String>,
    dropped: &mut Vec<String>,
    extras: &mut Extras,
) -> Option<Call> {
    let mut cx = Ctx {
        vars: HashMap::new(),
        files: files.to_vec(),
    };
    for (k, v) in [
        ("packagename", id),
        ("env:chocolateypackagename", id),
        ("env:chocolateypackageversion", version),
        ("env:packageversion", version),
        ("version", version),
    ] {
        cx.vars.insert(k.into(), Val::Str(v.into()));
    }
    let mut call: Option<Call> = None;
    for st in joined_statements(&strip_comments(script)) {
        let lower = st.to_ascii_lowercase();
        // Everything after the install is extras (PATH shims, file associations, messages):
        // devices don't get them, the console lists them.
        if call.as_ref().is_some_and(|c| !c.unzip) {
            if !is_message(&st) {
                dropped.push(short(&st));
            }
            continue;
        }
        // Assignment.
        if let Some(rest) = st.strip_prefix('$') {
            if let Some((name, value)) = rest.split_once('=') {
                let name = name.trim();
                if name
                    .chars()
                    .all(|c| c.is_alphanumeric() || c == '_' || c == ':')
                    && !value.starts_with('=')
                {
                    let value = value.trim();
                    let v = if value.starts_with("@{") {
                        Val::Table(cx.table(value))
                    } else if let Some((_, a, b)) =
                        split_if(value).filter(|(c, _, _)| is_arch_test(c))
                    {
                        // The branch's value is its last statement that isn't a message.
                        let branch = if arch64 { a } else { b };
                        statements(&branch)
                            .into_iter()
                            .rfind(|s| !is_message(s))
                            .and_then(|s| cx.expr(&s))
                            .map(Val::Str)
                            .unwrap_or(Val::Unknown)
                    } else {
                        cx.expr(value).map(Val::Str).unwrap_or(Val::Unknown)
                    };
                    cx.vars.insert(name.to_ascii_lowercase(), v);
                    continue;
                }
            }
        }
        let t = tokens(&st);
        let cmd = t[0].to_ascii_lowercase();
        if IGNORED.contains(&cmd.as_str()) {
            continue;
        }
        // `Install-DotNetFramework` (chocolatey-dotnetfx.extension) downloads Microsoft's own
        // installer by `Url` and `Checksum` and runs it with fixed switches.
        let framework = cmd == "install-dotnetframework";
        let (download, unzip, pos) = match cmd.as_str() {
            "install-chocolateypackage" | "install-dotnetframework" => {
                (true, false, INSTALL_PKG_POS)
            }
            "install-chocolateyinstallpackage" => (false, false, INSTALL_FILE_POS),
            "install-chocolateyzippackage" => (true, true, ZIP_POS),
            "get-chocolateyunzip" | "unzip-chocolateyfile" => (false, true, UNZIP_POS),
            _ => (false, false, &[][..]),
        };
        if !pos.is_empty() {
            if call.is_some() {
                review.push(format!(
                    "script installs more than one thing: {}",
                    short(&st)
                ));
                return None;
            }
            let mut args = match arguments(&cx, &t, pos) {
                Ok(a) => a,
                Err(e) => {
                    review.push(e);
                    return None;
                }
            };
            if framework {
                args.insert("filetype".into(), Some("exe".into()));
                args.insert("silentargs".into(), Some("/q /norestart".into()));
            }
            call = Some(Call {
                download,
                unzip,
                args,
            });
            continue;
        }
        if extras.step(&cx, &st) {
            extras.taken.push(short(&st));
            continue;
        }
        if cmd == "return" || cmd == "exit" || cmd == "throw" {
            review.push(format!("script stops before installing: {}", short(&st)));
            return None;
        }
        // A plain (unconditional) change to a table of package arguments can't be followed.
        let changes_args = cx.vars.iter().any(|(name, v)| {
            matches!(v, Val::Table(_))
                && (lower.starts_with(&format!("${name}."))
                    || lower.starts_with(&format!("${name}[")))
        });
        if changes_args {
            review.push(format!(
                "script changes the package arguments: {}",
                short(&st)
            ));
            return None;
        }
        // Anything else before the install (checks for running programs, helper scripts,
        // conditional tweaks) is left out: the agent installs silently with the arguments read
        // above. Listed for the admin.
        dropped.push(short(&st));
    }
    call
}

/// Whether the package holds programs of its own.
fn carries_programs(files: &[String]) -> bool {
    files
        .iter()
        .any(|f| f.to_ascii_lowercase().ends_with(".exe"))
}

/// The package itself is the archive: Chocolatey puts every program in it on the PATH.
fn own_programs(files: &[String], extras: Extras, review: &mut Vec<String>) -> ArchivePlan {
    // Names with special characters are written encoded in a package (`%2B`); unpacked by the
    // agent they would stay so.
    if files
        .iter()
        .any(|f| f.starts_with("tools/") && f.contains('%'))
    {
        review.push("the package has file names an archive app can't use".into());
    }
    let in_tools = files
        .iter()
        .filter(|f| f.to_ascii_lowercase().ends_with(".exe"))
        .all(|f| f.starts_with("tools/"));
    archive_plan(
        extras,
        Some("tools"),
        "",
        review,
        in_tools.then(|| "tools".into()),
    )
}

/// The plan of an archive the script unpacks to `$toolsDir<dest>`, whose own top is `top`.
fn archive_plan(
    extras: Extras,
    top: Option<&str>,
    dest: &str,
    review: &mut Vec<String>,
    root: Option<String>,
) -> ArchivePlan {
    let mut inside = |p: &str| -> Option<String> {
        let p = p.strip_prefix(TOOLS)?.replace('\\', "/");
        let p = p.trim_matches('/');
        match mdm_core::archive_app::below(p, dest) {
            Some(rest) => Some(match top {
                Some(t) => format!("{t}/{rest}"),
                None => rest.to_string(),
            }),
            None => {
                review.push(format!("{p} isn't a file of the archive"));
                None
            }
        }
    };
    let mut plan = ArchivePlan {
        root,
        every_program: true,
        ..Default::default()
    };
    for c in extras.commands {
        if let Some(path) = inside(&c.path) {
            plan.commands.push(Command { path, ..c });
        }
    }
    for s in extras.shortcuts {
        if let Some(path) = inside(&s.path) {
            plan.shortcuts.push(Shortcut { path, ..s });
        }
    }
    for g in extras.gui {
        if let Some(path) = inside(&g) {
            if !plan.shortcuts.iter().any(|s| s.path == path) {
                plan.shortcuts.push(Shortcut {
                    name: crate::archive::stem(&path).to_string(),
                    path,
                    args: String::new(),
                });
            }
        }
    }
    plan.hidden = extras.hidden.iter().filter_map(|h| inside(h)).collect();
    plan
}

fn archive_installer(archive: ArchivePlan) -> InstallerPlan {
    InstallerPlan {
        format: Format::Archive,
        url: None,
        embedded: None,
        nested: None,
        archive: Some(archive),
        checksum: None,
        architecture: None,
        scope: Some("machine".into()),
        installer_type: "zip".into(),
        install_args: vec![],
        msi_properties: vec![],
        product_code: None,
        display_name: None,
        display_name_prefix: false,
        display_version: None,
        android: None,
        alpine: None,
        abi: None,
    }
}

fn checksum(value: Option<&String>, kind: Option<&String>) -> Option<Checksum> {
    let hex = value?.trim().to_ascii_lowercase();
    if hex.is_empty() || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let algorithm = match kind.map(|k| k.to_ascii_lowercase()) {
        Some(k) if ["sha256", "sha512", "sha1", "md5"].contains(&k.as_str()) => k,
        _ => match hex.len() {
            64 => "sha256".into(),
            128 => "sha512".into(),
            40 => "sha1".into(),
            _ => "md5".into(),
        },
    };
    Some(Checksum { algorithm, hex })
}

/// Silent arguments for a format: MSI keeps only `PROPERTY=value` (the agent passes `/qn` and
/// `/norestart` itself); EXE keeps the switches. Log switches pointing at `$env:TEMP` paths are
/// dropped. Tokens with quotes or unresolved variables go to review.
fn split_args(
    format: Format,
    silent: &str,
    review: &mut Vec<String>,
) -> (Vec<String>, Vec<String>) {
    let mut words = Vec::new();
    let mut cur = String::new();
    let mut dq = false;
    for c in silent.chars() {
        match c {
            '"' | '\'' => dq = !dq,
            c if c.is_whitespace() && !dq => {
                if !cur.is_empty() {
                    words.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        words.push(cur);
    }
    let mut args = Vec::new();
    let mut props = Vec::new();
    let mut skip_next = false;
    for w in words {
        if skip_next {
            skip_next = false;
            continue;
        }
        let l = w.to_ascii_lowercase();
        if l.starts_with("/l") && format == Format::Msi {
            skip_next = !w.contains('=') && !w.contains('\\');
            continue;
        }
        if l.starts_with("/log") || l.starts_with("/log=") {
            continue;
        }
        if w.contains(UNRESOLVED) {
            review.push(format!(
                "installer switch {} uses a value the script computes",
                w.replace(UNRESOLVED, "$…")
            ));
            continue;
        }
        match format {
            Format::Msi => {
                if l.starts_with("/q") || l == "/norestart" || l == "/passive" {
                    continue;
                }
                if w.contains('=') && w.starts_with(|c: char| c.is_ascii_uppercase()) {
                    if crate::risky_msi_property(&w) {
                        review.push(format!("MSI property {w} needs a person to check it"));
                    }
                    props.push(w);
                } else {
                    review.push(format!("MSI switch {w} isn't a property"));
                }
            }
            Format::Exe
            | Format::Archive
            | Format::Msix
            | Format::Deb
            | Format::Apk
            | Format::Rpm
            | Format::Alpine
            | Format::Freebsd
            | Format::Chart
            | Format::Image
            | Format::Unknown => args.push(w),
        }
    }
    (args, props)
}

fn is_kb(id: &str) -> bool {
    let digits = id.get(2..).unwrap_or_default();
    id.get(..2).is_some_and(|p| p.eq_ignore_ascii_case("kb"))
        && !digits.is_empty()
        && digits.bytes().all(|b| b.is_ascii_digit())
}

/// Convert a package: metadata from the `.nuspec`, the installer from the script. `arch64`
/// prefers the 64-bit URL or file when there is one.
pub fn convert<R>(pkg: &Package<R>, arch64: bool) -> Resolved {
    let n = &pkg.nuspec;
    let mut review = Vec::new();
    let deps: Vec<String> = n
        .dependencies
        .iter()
        .map(|(id, v)| match v {
            Some(v) => format!("{id}@{v}"),
            None => id.clone(),
        })
        .collect();
    let mut r = Resolved {
        image: None,
        chart: None,
        id: n.id.clone(),
        version: n.version.clone(),
        name: n.title.clone().or_else(|| Some(n.id.clone())),
        publisher: n.authors.clone(),
        description: crate::about::text(n.summary.as_deref(), n.description.as_deref()),
        installer: None,
        review: vec![],
        script: pkg.script.clone(),
        dropped: vec![],
        dependencies: deps,
        icon_url: n.icon_url.clone(),
        project_url: n.project_url.clone(),
        anti_features: vec![],
        package_sets: vec![],
        signer: None,
        license: None,
    };
    // What the package needs is not a review note: it is in `dependencies`, and mdm-api works out
    // whether it is tracked and approved (docs/design/app-dependencies.md).
    let Some(script) = &pkg.script else {
        if carries_programs(&pkg.files) {
            let plan = own_programs(&pkg.files, Extras::default(), &mut review);
            r.installer = Some(archive_installer(plan));
        } else if !n.dependencies.is_empty() {
            review.push("meta package without an install script: track the package it depends on (often <id>.install)".into());
        } else {
            review.push("package has no tools/chocolateyInstall.ps1".into());
        }
        r.review = review;
        return r;
    };
    let mut dropped = Vec::new();
    let mut extras = Extras::default();
    let call = parse_script(
        script,
        (&n.id, &n.version),
        &pkg.files,
        arch64,
        &mut review,
        &mut dropped,
        &mut extras,
    );
    // An installer does its own work, so steps around it are extras. An archive has nobody else
    // to do them.
    if call.as_ref().is_some_and(|c| c.unzip) {
        review.extend(
            dropped
                .drain(..)
                .map(|d| format!("the script also does: {d}")),
        );
    }
    if call.as_ref().is_some_and(|c| !c.unzip) {
        dropped.append(&mut extras.taken);
    }
    // Programs in the package and a script that only marks them.
    if call.is_none() && review.is_empty() {
        if dropped.is_empty() && carries_programs(&pkg.files) {
            let plan = own_programs(&pkg.files, extras, &mut review);
            r.installer = Some(archive_installer(plan));
            r.review = review;
            return r;
        }
        review.push(
            "script has no Install-ChocolateyPackage or Install-ChocolateyInstallPackage".into(),
        );
    }
    dropped.extend(
        n.dependencies
            .iter()
            .filter(|(id, _)| is_kb(id))
            .map(|(id, _)| format!("needs the Windows update {id} on older Windows")),
    );
    r.dropped = dropped;
    let Some(call) = call else {
        r.review = review;
        return r;
    };
    let a = &call.args;
    let raw = |k: &str| a.get(k).cloned().flatten();
    let get = |k: &str| resolved(raw(k));
    let file_type = if call.unzip {
        "zip".into()
    } else {
        get("filetype").unwrap_or_default().to_ascii_lowercase()
    };
    let format = match file_type.as_str() {
        "zip" if call.unzip => Format::Archive,
        "msi" => Format::Msi,
        "exe" => Format::Exe,
        other => {
            review.push(format!(
                "installer type {} isn't converted (MSI or EXE only)",
                if other.is_empty() { "(missing)" } else { other }
            ));
            r.review = review;
            return r;
        }
    };
    let (args, props) = split_args(format, &raw("silentargs").unwrap_or_default(), &mut review);
    if format == Format::Exe && args.is_empty() {
        review.push("EXE installer without silent switches".into());
    }
    let (display_name, display_name_prefix) =
        match get("softwarename").and_then(|s| software_name(&s)) {
            Some((name, prefix)) => (Some(name), prefix),
            None => match n.title.as_deref().map(title_name) {
                Some((name, prefix)) => (Some(name), prefix),
                None => (None, false),
            },
        };
    let archive = call.unzip.then(|| {
        if a.get("specificfolder").is_some() {
            review.push("only one folder of the zip is unpacked".into());
        }
        let dest = get("unziplocation").and_then(|d| Some(d.strip_prefix(TOOLS)?.to_string()));
        let Some(dest) = dest else {
            review.push("the zip isn't unpacked into the package's own folder".into());
            return ArchivePlan::default();
        };
        let dest = dest.replace('\\', "/");
        archive_plan(extras, None, dest.trim_matches('/'), &mut review, None)
    });
    let mut plan = InstallerPlan {
        format,
        url: None,
        embedded: None,
        nested: None,
        archive,
        checksum: None,
        architecture: None,
        scope: Some("machine".into()),
        installer_type: file_type.clone(),
        install_args: args,
        msi_properties: props,
        product_code: None,
        display_name,
        display_name_prefix,
        display_version: None,
        android: None,
        alpine: None,
        abi: None,
    };
    if call.download {
        let (url, sum, sum_type, arch) = match get("url64bit") {
            Some(u) if arch64 => (
                Some(u),
                get("checksum64"),
                get("checksumtype64").or(get("checksumtype")),
                "x64",
            ),
            _ => (get("url"), get("checksum"), get("checksumtype"), "x86"),
        };
        match url {
            Some(u) if u.starts_with("https://") => plan.url = Some(u),
            Some(u) => {
                review.push(format!("{INSECURE_URL}{u}"));
                plan.url = Some(u);
            }
            None => review.push("installer URL can't be read from the script".into()),
        }
        plan.checksum = checksum(sum.as_ref(), sum_type.as_ref());
        match &plan.checksum {
            None => review.push("script has no installer checksum".into()),
            Some(c) if !c.is_strong() => {
                review.push(format!("installer checksum is {} only", c.algorithm))
            }
            _ => {}
        }
        plan.architecture = Some(arch.into());
    } else {
        let (file, arch) = match get("file64") {
            Some(f) if arch64 => (Some(f), "x64"),
            _ => (get("file"), "x86"),
        };
        match file.as_deref().and_then(|f| f.strip_prefix(TOOLS)) {
            Some(rest) => {
                let path = format!(
                    "tools/{}",
                    rest.trim_start_matches(['\\', '/']).replace('\\', "/")
                );
                if path.contains("..") || !pkg.files.iter().any(|f| f.eq_ignore_ascii_case(&path)) {
                    review.push(format!("embedded installer {path} isn't in the package"));
                } else {
                    plan.embedded = Some(path);
                }
            }
            None => review.push("embedded installer path can't be read from the script".into()),
        }
        plan.architecture = Some(arch.into());
    }
    r.installer = Some(plan);
    r.review = review;
    r
}

/// A script with checksums (16+ hex digits) and digit runs (versions) masked, for noticing that
/// an update changed what the script does or where it downloads from, not just which version.
pub fn script_shape(script: &str) -> String {
    let src = strip_comments(script);
    let words: Vec<String> = src
        .split_whitespace()
        .map(|w| {
            let mut out = String::new();
            let chars: Vec<char> = w.chars().collect();
            let mut i = 0;
            while i < chars.len() {
                let hex_end = chars[i..]
                    .iter()
                    .position(|c| !c.is_ascii_hexdigit())
                    .map(|n| i + n)
                    .unwrap_or(chars.len());
                if hex_end - i >= 16 {
                    out.push('H');
                    i = hex_end;
                } else if chars[i].is_ascii_digit() {
                    while i < chars.len() && chars[i].is_ascii_digit() {
                        i += 1;
                    }
                    out.push('#');
                } else {
                    out.push(chars[i]);
                    i += 1;
                }
            }
            out
        })
        .collect();
    words.join(" ")
}

/// The name Windows lists the app under, from Chocolatey's `softwareName`: as it is, or the start
/// of it when the package matches with a trailing `*` (`'Notepad\+\+*'`, written for `-match`
/// or `-like`). Any other pattern says nothing usable.
fn software_name(s: &str) -> Option<(String, bool)> {
    let s = s.trim();
    let (body, prefix) = match s.strip_suffix('*') {
        // `App.*` as a regex: the dot is part of the wildcard.
        Some(b) => (
            b.strip_suffix('.')
                .filter(|x| !x.ends_with('\\'))
                .unwrap_or(b),
            true,
        ),
        None => (s, false),
    };
    if body.contains(['*', '?']) {
        return None;
    }
    // Regex escapes of punctuation (`\+`, `\.`) stand for the character itself.
    let mut out = String::new();
    let mut chars = body.chars().peekable();
    while let Some(c) = chars.next() {
        match (c, chars.peek()) {
            ('\\', Some(&n)) if !n.is_alphanumeric() => {
                out.push(n);
                chars.next();
            }
            _ => out.push(c),
        }
    }
    let out = out.trim_end().to_string();
    (!out.is_empty()).then_some((out, prefix))
}

/// The package title as a name to look for: Chocolatey's `.install` packages add " (Install)",
/// which Windows never shows, so only the start of the name is known.
fn title_name(t: &str) -> (String, bool) {
    match t.trim().strip_suffix("(Install)").map(str::trim_end) {
        Some(b) if !b.is_empty() => (b.to_string(), true),
        _ => (t.trim().to_string(), false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn nupkg(
        id: &str,
        version: &str,
        script: Option<&str>,
        extra: &[(&str, &[u8])],
        deps: &str,
    ) -> Vec<u8> {
        let mut buf = std::io::Cursor::new(Vec::new());
        {
            let mut z = zip::ZipWriter::new(&mut buf);
            let o = zip::write::SimpleFileOptions::default();
            z.start_file(format!("{id}.nuspec"), o).unwrap();
            write!(z, r#"<?xml version="1.0"?><package xmlns="http://schemas.microsoft.com/packaging/2015/06/nuspec.xsd"><metadata><id>{id}</id><version>{version}</version><title>Test App</title><authors>Vendor</authors><summary>Sum</summary><dependencies>{deps}</dependencies></metadata></package>"#).unwrap();
            if let Some(s) = script {
                z.start_file("tools/chocolateyInstall.ps1", o).unwrap();
                z.write_all(s.as_bytes()).unwrap();
            }
            for (n, b) in extra {
                z.start_file(*n, o).unwrap();
                z.write_all(b).unwrap();
            }
            z.finish().unwrap();
        }
        buf.into_inner()
    }

    #[test]
    fn dotnet_framework_package_converts() {
        let script = r#"
$version = '4.8'
$arguments = @{
    PackageName = "netfx-$version"
    Release = 528040
    Version = $version
    ProductNameWithVersion = "Microsoft .NET Framework $version"
    Url = 'https://download.visualstudio.microsoft.com/download/pr/x/ndp48-x86-x64-allos-enu.exe'
    Checksum = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'
    ChecksumType = 'sha256'
}

Install-DotNetFramework @arguments
"#;
        let pkg = Package::open(nupkg(
            "netfx-4.8",
            "4.8.0.20220524",
            Some(script),
            &[],
            r#"<dependency id="chocolatey-dotnetfx.extension" version="1.0.1" /><dependency id="KB2919355" version="1.0.20160915" />"#,
        ))
        .unwrap();
        let r = convert(&pkg, true);
        assert!(r.review.is_empty(), "{:?}", r.review);
        assert!(r.dropped.iter().any(|d| d.contains("KB2919355")));
        let p = r.installer.unwrap();
        assert_eq!(p.format, Format::Exe);
        assert_eq!(p.install_args, ["/q", "/norestart"]);
        assert!(p.url.unwrap().ends_with("ndp48-x86-x64-allos-enu.exe"));
        assert!(p.checksum.unwrap().is_strong());
    }

    #[test]
    fn download_package_with_hashtable() {
        let script = r#"
$ErrorActionPreference = 'Stop'; # stop on all errors
$toolsDir   = "$(Split-Path -parent $MyInvocation.MyCommand.Definition)"
$url        = 'https://www.7-zip.org/a/7z2408.msi'
$url64      = "https://www.7-zip.org/a/7z$($env:ChocolateyPackageVersion.Replace('.',''))-x64.msi"
<# block
comment #>
$packageArgs = @{
  packageName   = $env:ChocolateyPackageName
  fileType      = 'MSI'
  url           = $url
  url64bit      = 'https://www.7-zip.org/a/7z2408-x64.msi'
  softwareName  = '7-Zip*'
  checksum      = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'
  checksumType  = 'sha256'
  checksum64    = 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB'
  checksumType64= 'sha256'
  silentArgs    = "/qn /norestart /l*v `"$($env:TEMP)\$($packageName).$($env:chocolateyPackageVersion).MsiInstall.log`" ALLUSERS=1"
  validExitCodes= @(0, 3010, 1641)
}
Install-ChocolateyPackage @packageArgs
Write-Host "done"
"#;
        let pkg = Package::open(nupkg(
            "7zip.install",
            "24.8.0",
            Some(script),
            &[],
            r#"<dependency id="chocolatey-core.extension" version="1.3.3" />"#,
        ))
        .unwrap();
        let r = convert(&pkg, true);
        assert!(r.review.is_empty(), "{:?}", r.review);
        let p = r.installer.unwrap();
        assert_eq!(p.format, Format::Msi);
        assert_eq!(
            p.url.as_deref(),
            Some("https://www.7-zip.org/a/7z2408-x64.msi")
        );
        assert_eq!(p.checksum.as_ref().unwrap().hex, "b".repeat(64));
        assert_eq!(p.msi_properties, vec!["ALLUSERS=1"]);
        // softwareName '7-Zip*': the start of the name Windows lists.
        assert_eq!(p.display_name.as_deref(), Some("7-Zip"));
        assert!(p.display_name_prefix);
        assert_eq!(r.name.as_deref(), Some("Test App"));
        let r32 = convert(&pkg, false);
        assert_eq!(
            r32.installer.unwrap().url.as_deref(),
            Some("https://www.7-zip.org/a/7z2408.msi")
        );
    }

    #[test]
    fn software_name_patterns() {
        assert_eq!(
            software_name("Notepad\\+\\+*"),
            Some(("Notepad++".into(), true))
        );
        assert_eq!(
            software_name("Git version 2.*"),
            Some(("Git version 2".into(), true))
        );
        assert_eq!(software_name("7-Zip.*"), Some(("7-Zip".into(), true)));
        assert_eq!(
            software_name("Notepad++ (64-bit x64)"),
            Some(("Notepad++ (64-bit x64)".into(), false))
        );
        assert_eq!(software_name("C:\\Apps"), Some(("C:\\Apps".into(), false)));
        assert_eq!(software_name("*Zip*"), None);
        assert_eq!(software_name("App ? x64"), None);
        assert_eq!(software_name("*"), None);
        assert_eq!(
            title_name("Notepad++ (Install)"),
            ("Notepad++".into(), true)
        );
        assert_eq!(title_name("WinMerge"), ("WinMerge".into(), false));
    }

    #[test]
    fn wildcard_software_name_is_a_prefix() {
        // As notepadplusplus.install 8.9.9.1 writes it: the name Windows shows was "Notepad++
        // (Install)", the package title, and the installed app was never found.
        let script = "$toolsPath = Split-Path -parent $MyInvocation.MyCommand.Definition\n\
            $packageArgs = @{\n  packageName = $env:ChocolateyPackageName\n  fileType = 'exe'\n\
            file64 = \"$toolsPath\\npp.8.9.9.1.Installer.x64.exe\"\n  softwareName = 'Notepad\\+\\+*'\n\
            silentArgs = '/S'\n  validExitCodes = @(0)\n}\nInstall-ChocolateyInstallPackage @packageArgs\n";
        let pkg = Package::open(nupkg(
            "notepadplusplus.install",
            "8.9.9.1",
            Some(script),
            &[("tools/npp.8.9.9.1.Installer.x64.exe", b"MZ")],
            "",
        ))
        .unwrap();
        let p = convert(&pkg, true).installer.unwrap();
        assert_eq!(p.display_name.as_deref(), Some("Notepad++"));
        assert!(p.display_name_prefix);
    }

    #[test]
    fn embedded_exe_with_named_args() {
        let script = "$toolsDir = Split-Path $MyInvocation.MyCommand.Definition\n\
            $file = Join-Path $toolsDir 'npp.8.7.Installer.x64.exe'\n\
            Install-ChocolateyInstallPackage -PackageName $packageName -FileType 'exe' `\n  -File64 $file -SilentArgs '/S' -SoftwareName 'Notepad++ (64-bit x64)'\n\
            Remove-Item \"$toolsDir\\*.exe\" -Force -ea 0\n";
        let pkg = Package::open(nupkg(
            "notepadplusplus.install",
            "8.7.0",
            Some(script),
            &[("tools/npp.8.7.Installer.x64.exe", b"MZ")],
            "",
        ))
        .unwrap();
        let r = convert(&pkg, true);
        assert!(r.review.is_empty(), "{:?}", r.review);
        let p = r.installer.unwrap();
        assert_eq!(
            p.embedded.as_deref(),
            Some("tools/npp.8.7.Installer.x64.exe")
        );
        assert_eq!(p.install_args, vec!["/S"]);
        assert_eq!(p.display_name.as_deref(), Some("Notepad++ (64-bit x64)"));
        assert!(!p.display_name_prefix);
        let mut pkg = pkg;
        assert_eq!(
            pkg.file("tools/npp.8.7.Installer.x64.exe", 10).unwrap(),
            b"MZ"
        );
    }

    #[test]
    fn script_shape_ignores_versions() {
        let h1 = "a".repeat(64);
        let h2 = "0b".repeat(32);
        let a = format!("$url = 'https://x/app-1.2.3.exe'\n$checksum = '{h1}'\n# note\nInstall-ChocolateyPackage @a");
        let b = format!(
            "$url = 'https://x/app-1.30.0.exe'\n$checksum = '{h2}'\nInstall-ChocolateyPackage @a"
        );
        assert_eq!(script_shape(&a), script_shape(&b));
        let c = b.replace("https://x/", "https://elsewhere/");
        assert_ne!(script_shape(&b), script_shape(&c));
        let d = b.replace("Install-", "Start-Process cmd\nInstall-");
        assert_ne!(script_shape(&b), script_shape(&d));
    }

    #[test]
    fn community_package_shapes() {
        // 7-Zip: the installer is picked by an architecture test and Get-Item; shims after.
        let script = r#"$ErrorActionPreference = 'Stop'

$toolsDir = "$(Split-Path -parent $MyInvocation.MyCommand.Definition)"
$filePath = if ((Get-OSArchitectureWidth 64) -and $env:chocolateyForceX86 -ne $true) {
       Write-Host "Installing 64 bit version" ; Get-Item $toolsDir\*_x64.exe }
else { Write-Host "Installing 32 bit version" ; Get-Item $toolsDir\*_x32.exe }

$packageArgs = @{
  packageName    = '7zip.install'
  fileType       = 'exe'
  softwareName   = '7-zip*'
  file           = $filePath
  silentArgs     = '/S'
  validExitCodes = @(0)
}
Install-ChocolateyInstallPackage @packageArgs
Remove-Item $toolsDir\*.exe -ea 0 -force

$installLocation = Get-AppInstallLocation $packageArgs.softwareName
if (!$installLocation)  { Write-Warning "Can't find 7zip install location"; return }
Write-Host "7zip installed to '$installLocation'"

Install-BinFile '7z' $installLocation\7z.exe
"#;
        let files: &[(&str, &[u8])] = &[
            ("tools/7z2606_x64.exe", b"MZ"),
            ("tools/7z2606_x32.exe", b"MZ"),
        ];
        let pkg = Package::open(nupkg("7zip.install", "26.6.0", Some(script), files, "")).unwrap();
        let r = convert(&pkg, true);
        assert!(r.review.is_empty(), "{:?}", r.review);
        let p = r.installer.as_ref().unwrap();
        assert_eq!(p.embedded.as_deref(), Some("tools/7z2606_x64.exe"));
        assert_eq!(p.install_args, vec!["/S"]);
        assert!(
            r.dropped.iter().any(|d| d.starts_with("Install-BinFile")),
            "{:?}",
            r.dropped
        );
        let r = convert(&pkg, false);
        assert_eq!(
            r.installer.unwrap().embedded.as_deref(),
            Some("tools/7z2606_x32.exe")
        );

        // VLC: package parameters and registry tweaks after the install are left out.
        let script = r#"$ErrorActionPreference = 'Stop'
$toolsDir = Split-Path $MyInvocation.MyCommand.Definition
$packageArgs = @{
  packageName    = 'vlc.install'
  fileType       = 'exe'
  file           = "$toolsDir\vlc-3.0.24-win32_x32.exe"
  file64         = "$toolsDir\vlc-3.0.24-win64_x64.exe"
  silentArgs     = '/S'
  validExitCodes = @(0, 1223)
}
Install-ChocolateyInstallPackage @packageArgs
Remove-Item ($toolsDir + '\*.' + $packageArgs.fileType)
$pp = Get-PackageParameters
if ($pp.Language) {
    Set-ItemProperty HKCU:\Software\VideoLAN\VLC Lang $pp.Language
}
"#;
        let files: &[(&str, &[u8])] = &[
            ("tools/vlc-3.0.24-win32_x32.exe", b"MZ"),
            ("tools/vlc-3.0.24-win64_x64.exe", b"MZ"),
        ];
        let r = convert(
            &Package::open(nupkg("vlc.install", "3.0.24", Some(script), files, "")).unwrap(),
            true,
        );
        assert!(r.review.is_empty(), "{:?}", r.review);
        assert_eq!(
            r.installer.unwrap().embedded.as_deref(),
            Some("tools/vlc-3.0.24-win64_x64.exe")
        );
        assert_eq!(r.dropped.len(), 3, "{:?}", r.dropped);
    }

    #[test]
    fn zips_become_archive_apps() {
        let sum = "ab".repeat(32);
        let script = format!(
            r#"$ErrorActionPreference = 'Stop'
$toolsDir = "$(Split-Path -parent $MyInvocation.MyCommand.Definition)"
$packageArgs = @{{
  packageName    = $env:ChocolateyPackageName
  unzipLocation  = "$toolsDir\app"
  url            = 'https://x.example/app-32.zip'
  url64bit       = 'https://x.example/app-64.zip'
  checksum       = '{sum}'
  checksumType   = 'sha256'
  checksum64     = '{sum}'
}}
Install-ChocolateyZipPackage @packageArgs
$programs = [Environment]::GetFolderPath('CommonPrograms')
$lnk = Join-Path $programs 'My App.lnk'
Install-ChocolateyShortcut -ShortcutFilePath $lnk -TargetPath "$toolsDir\app\bin\app.exe" -Arguments '--gui'
Install-BinFile -Name 'myapp' -Path "$toolsDir\app\bin\app.exe"
New-Item "$toolsDir\app\bin\update.exe.ignore" -Type file -Force | Out-Null
Write-Host "done"
"#
        );
        let open = |s: &str, f: &[(&str, &[u8])]| {
            Package::open(nupkg("a", "1.2", Some(s), f, "")).unwrap()
        };
        let r = convert(&open(&script, &[]), true);
        assert!(r.review.is_empty(), "{:?}", r.review);
        let p = r.installer.unwrap();
        assert_eq!(p.format, Format::Archive);
        assert_eq!(p.url.as_deref(), Some("https://x.example/app-64.zip"));
        assert_eq!(p.architecture.as_deref(), Some("x64"));
        let a = p.archive.unwrap();
        assert!(a.every_program && a.root.is_none());
        assert_eq!(a.commands[0].path, "bin/app.exe");
        assert_eq!(a.commands[0].name, "myapp");
        assert_eq!(a.shortcuts[0].name, "My App");
        assert_eq!(a.shortcuts[0].args, "--gui");
        assert_eq!(a.hidden, ["bin/update.exe"]);

        // A step nobody would do is a reason to look.
        let more = format!("{script}\nStart-Process \"$toolsDir\\app\\bin\\app.exe\"");
        let r = convert(&open(&more, &[]), true);
        assert!(r.installer.is_some());
        assert!(
            r.review[0].contains("also does: Start-Process"),
            "{:?}",
            r.review
        );

        // The zip lies in the package.
        let script = "$toolsDir = Split-Path -parent $MyInvocation.MyCommand.Definition\nGet-ChocolateyUnzip -FileFullPath \"$toolsDir\\a_x32.zip\" -FileFullPath64 \"$toolsDir\\a_x64.zip\" -Destination $toolsDir\nRemove-Item \"$toolsDir\\a_x64.zip\" -Force";
        let files: &[(&str, &[u8])] = &[("tools/a_x32.zip", b"PK"), ("tools/a_x64.zip", b"PK")];
        let r = convert(&open(script, files), true);
        assert!(r.review.is_empty(), "{:?}", r.review);
        assert_eq!(
            r.installer.unwrap().embedded.as_deref(),
            Some("tools/a_x64.zip")
        );
    }

    #[test]
    fn packages_that_carry_their_programs() {
        let files: &[(&str, &[u8])] = &[("tools/jq.exe", b"MZ"), ("tools/LICENSE.txt", b"x")];
        let r = convert(
            &Package::open(nupkg("jq", "1.8", None, files, "")).unwrap(),
            true,
        );
        assert!(r.review.is_empty(), "{:?}", r.review);
        let p = r.installer.unwrap();
        assert!(p.url.is_none() && p.embedded.is_none());
        let a = p.archive.unwrap();
        assert_eq!(a.root.as_deref(), Some("tools"));
        assert!(a.every_program);
        // A script that only marks a program as one with a window.
        let script = "$tools = Split-Path $MyInvocation.MyCommand.Definition\nSet-Content -Path \"$tools\\jq.exe.gui\" -Value $null";
        let r = convert(
            &Package::open(nupkg("jq", "1.8", Some(script), files, "")).unwrap(),
            true,
        );
        assert!(r.review.is_empty(), "{:?}", r.review);
        let a = r.installer.unwrap().archive.unwrap();
        assert_eq!(a.shortcuts[0].path, "tools/jq.exe");
        // No program, no script: as before.
        let r = convert(
            &Package::open(nupkg("m", "1", None, &[], "")).unwrap(),
            true,
        );
        assert!(r.installer.is_none() && !r.review.is_empty());
    }

    #[test]
    fn positional_args_and_review_cases() {
        let script = "Install-ChocolateyPackage 'app' 'exe' '/VERYSILENT' 'https://x.example/app.exe' -Checksum 0123456789abcdef0123456789abcdef -ChecksumType md5";
        let pkg = Package::open(nupkg("app", "1.0", Some(script), &[], "")).unwrap();
        let r = convert(&pkg, true);
        assert_eq!(
            r.installer.as_ref().unwrap().url.as_deref(),
            Some("https://x.example/app.exe")
        );
        assert_eq!(r.review, vec!["installer checksum is md5 only"]);

        let script = "$pp = Get-PackageParameters\nif ($pp.NoDesktop) { $x = 1 }\nInstall-ChocolateyPackage 'a' 'exe' '/S' 'https://x/a.exe'";
        let r = convert(
            &Package::open(nupkg("a", "1", Some(script), &[], "")).unwrap(),
            true,
        );
        // The package-parameter tweak is left out and listed; the install converts.
        assert_eq!(r.review, vec!["script has no installer checksum"]);
        assert!(r.installer.is_some());
        assert_eq!(r.dropped, vec!["if ($pp.NoDesktop) { $x = 1 }"]);

        let script = "Install-SomethingElse 'a' 'https://x/a.zip'";
        let r = convert(
            &Package::open(nupkg("a", "1", Some(script), &[], "")).unwrap(),
            true,
        );
        assert!(r.installer.is_none());
        assert!(
            r.review[0].contains("no Install-ChocolateyPackage"),
            "{:?}",
            r.review
        );
        assert!(r.dropped[0].contains("Install-SomethingElse"));

        let script = "$packageArgs = @{ fileType = 'exe'; url = 'https://x/a.exe'; silentArgs = '/S' }\n$packageArgs.url = 'https://evil/a.exe'\nInstall-ChocolateyPackage @packageArgs";
        let r = convert(
            &Package::open(nupkg("a", "1", Some(script), &[], "")).unwrap(),
            true,
        );
        assert!(r.installer.is_none());
        assert!(
            r.review[0].contains("changes the package arguments"),
            "{:?}",
            r.review
        );

        let script = "if (Test-Path x) { return }\nreturn\nInstall-ChocolateyPackage 'a' 'exe' '/S' 'https://x/a.exe'";
        let r = convert(
            &Package::open(nupkg("a", "1", Some(script), &[], "")).unwrap(),
            true,
        );
        assert!(
            r.review[0].contains("stops before installing"),
            "{:?}",
            r.review
        );

        let r = convert(
            &Package::open(nupkg(
                "a",
                "1",
                None,
                &[],
                r#"<dependency id="a.install" version="[1]" />"#,
            ))
            .unwrap(),
            true,
        );
        assert!(r.review.iter().any(|x| x.contains("meta package")));
        assert_eq!(r.dependencies, vec!["a.install@[1]"]);
        assert_eq!(r.review.len(), 1, "{:?}", r.review);

        let script = "Install-ChocolateyPackage 'a' 'exe' '/S' 'http://x/a.exe' -checksum64 x";
        let r = convert(
            &Package::open(nupkg("a", "1", Some(script), &[], "")).unwrap(),
            true,
        );
        assert!(r.review.iter().any(|x| x.contains("HTTPS")));
    }
}
