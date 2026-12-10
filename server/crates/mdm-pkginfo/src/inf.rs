// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! What a Windows driver package says about itself: the INF files of a driver `.cab` read for
//! provider, class, version, date, processors and hardware IDs, so an admin adding a driver by
//! hand never types them (docs/design/windows-updates-from-the-wsus-catalog.md, "Driver updates
//! from Windows Update").

use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

/// One INF file.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct Inf {
    pub file: String,
    pub class: Option<String>,
    pub provider: Option<String>,
    pub version: Option<String>,
    /// `YYYY-MM-DD`.
    pub date: Option<String>,
    /// `AMD64`, `ARM64`, `X86`, as the Microsoft Update Catalog names them.
    pub architectures: Vec<String>,
    /// Upper case, without repeats, in the file's order.
    pub hardware_ids: Vec<String>,
    /// What the file calls the hardware, without repeats.
    pub names: Vec<String>,
}

/// The package as one driver: the INF most of its hardware IDs are in, with the other INFs of the
/// same version.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct DriverPackage {
    /// A name to start from: the hardware's own when there is one, else provider and class.
    pub title: Option<String>,
    pub class: Option<String>,
    pub provider: Option<String>,
    pub version: Option<String>,
    pub date: Option<String>,
    pub architectures: Vec<String>,
    pub hardware_ids: Vec<String>,
    /// Every INF file in the package.
    pub infs: Vec<String>,
}

/// INFs are UTF-16 with a byte order mark, UTF-8, or an ANSI code page (read as Latin-1: IDs,
/// versions and section names are ASCII).
fn decode(b: &[u8]) -> String {
    let units = |le: bool| -> Vec<u16> {
        b[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| {
                if le {
                    u16::from_le_bytes([c[0], c[1]])
                } else {
                    u16::from_be_bytes([c[0], c[1]])
                }
            })
            .collect()
    };
    match b {
        [0xff, 0xfe, ..] => String::from_utf16_lossy(&units(true)),
        [0xfe, 0xff, ..] => String::from_utf16_lossy(&units(false)),
        _ => match std::str::from_utf8(b) {
            Ok(s) => s.trim_start_matches('\u{feff}').to_string(),
            Err(_) => b.iter().map(|&c| c as char).collect(),
        },
    }
}

/// The line without its comment (`;` outside quotes).
fn uncomment(line: &str) -> &str {
    let mut quoted = false;
    for (i, c) in line.char_indices() {
        match c {
            '"' => quoted = !quoted,
            ';' if !quoted => return line[..i].trim(),
            _ => {}
        }
    }
    line.trim()
}

/// Split at `sep` outside quotes.
fn split(s: &str, sep: char) -> Vec<&str> {
    let (mut out, mut from, mut quoted) = (vec![], 0, false);
    for (i, c) in s.char_indices() {
        if c == '"' {
            quoted = !quoted;
        } else if c == sep && !quoted {
            out.push(s[from..i].trim());
            from = i + sep.len_utf8();
        }
    }
    out.push(s[from..].trim());
    out
}

fn unquote(s: &str) -> String {
    let s = s.trim();
    match s.strip_prefix('"').and_then(|x| x.strip_suffix('"')) {
        Some(x) => x.replace("\"\"", "\""),
        None => s.to_string(),
    }
}

/// Section name (lower case) to its lines: key (as written) and value.
type Sections = BTreeMap<String, Vec<(String, String)>>;

fn sections(text: &str) -> Sections {
    let mut out = Sections::new();
    let mut name: Option<String> = None;
    let mut pending = String::new();
    for line in text.lines() {
        let line = uncomment(line);
        if let Some(head) = line.strip_suffix('\\').filter(|_| !line.starts_with('[')) {
            pending.push_str(head);
            continue;
        }
        let line = std::mem::take(&mut pending) + line;
        if let Some(s) = line.strip_prefix('[') {
            let s = s.split(']').next().unwrap_or_default();
            let s = s.trim().to_lowercase();
            out.entry(s.clone()).or_default();
            name = Some(s);
        } else if let (Some(n), false) = (&name, line.is_empty()) {
            let eq = split(&line, '=');
            if eq.len() > 1 {
                let value = line[line.find(eq[0]).unwrap_or(0) + eq[0].len()..].trim_start();
                let value = value.strip_prefix('=').unwrap_or(value).trim();
                if let Some(v) = out.get_mut(n) {
                    v.push((eq[0].to_string(), value.to_string()));
                }
            }
        }
    }
    out
}

/// `%token%` in `s` replaced from `[Strings]` (or the first localised one, US English first).
fn expand(s: &str, sec: &Sections) -> String {
    let lookup = |t: &str| {
        let find = |v: &Vec<(String, String)>| {
            v.iter()
                .find(|(k, _)| unquote(k).eq_ignore_ascii_case(t))
                .map(|(_, v)| unquote(v))
        };
        ["strings", "strings.0409"]
            .iter()
            .filter_map(|n| sec.get(*n))
            .find_map(find)
            .or_else(|| {
                sec.iter()
                    .filter(|(n, _)| n.starts_with("strings."))
                    .find_map(|(_, v)| find(v))
            })
    };
    let s = unquote(s);
    let mut out = String::new();
    let mut rest = s.as_str();
    while let Some(a) = rest.find('%') {
        out.push_str(&rest[..a]);
        let Some(len) = rest[a + 1..].find('%') else {
            out.push_str(&rest[a..]);
            return out.trim().to_string();
        };
        let token = &rest[a + 1..a + 1 + len];
        match lookup(token) {
            Some(v) => out.push_str(&v),
            None if token.is_empty() => out.push('%'),
            None => out.push_str(token),
        }
        rest = &rest[a + len + 2..];
    }
    out.push_str(rest);
    out.trim().to_string()
}

/// `02/08/2026` as `2026-02-08`.
fn date(s: &str) -> Option<String> {
    let p: Vec<u32> = s
        .split(['/', '-'])
        .map(|x| x.trim().parse().ok())
        .collect::<Option<_>>()?;
    match p[..] {
        [m, d, y]
            if (1..=12).contains(&m) && (1..=31).contains(&d) && (1980..10_000).contains(&y) =>
        {
            Some(format!("{y:04}-{m:02}-{d:02}"))
        }
        _ => None,
    }
}

/// The processor a models section's decoration (`NTamd64.10.0...16299`) is for; without one it is
/// for 32-bit Windows.
fn arch(decoration: &str) -> Option<&'static str> {
    let d = decoration.trim().to_ascii_lowercase();
    let d = d.split('.').next().unwrap_or_default();
    match d {
        "ntamd64" => Some("AMD64"),
        "ntarm64" => Some("ARM64"),
        "" | "nt" | "ntx86" => Some("X86"),
        _ => None, // ntia64, ntarm: no device MyDM manages
    }
}

fn push_new(v: &mut Vec<String>, seen: &mut BTreeSet<String>, s: String) {
    if !s.is_empty() && seen.insert(s.to_uppercase()) {
        v.push(s);
    }
}

/// Read one INF file.
pub fn parse(file: &str, bytes: &[u8]) -> Inf {
    let sec = sections(&decode(bytes));
    let version = |key: &str| {
        sec.get("version")?
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| expand(v, &sec))
            .filter(|v| !v.is_empty())
    };
    let mut inf = Inf {
        file: file.to_string(),
        class: version("Class"),
        provider: version("Provider"),
        ..Default::default()
    };
    if let Some(v) = version("DriverVer") {
        let (d, n) = v.split_once(',').unwrap_or((&v, ""));
        inf.date = date(d);
        inf.version = Some(n.trim().to_string()).filter(|n| {
            !n.is_empty()
                && n.split('.')
                    .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        });
    }
    let (mut ids, mut names, mut archs) = (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
    let mut read = BTreeSet::new();
    for (_, models) in sec.get("manufacturer").into_iter().flatten() {
        let parts = split(models, ',');
        let base = unquote(parts[0]).to_lowercase();
        let decorated = parts[1..].iter().map(|d| unquote(d));
        for d in std::iter::once(String::new()).chain(decorated) {
            let name = if d.is_empty() {
                base.clone()
            } else {
                format!("{base}.{}", d.to_lowercase())
            };
            let (Some(a), Some(lines)) = (arch(&d), sec.get(&name)) else {
                continue;
            };
            if !read.insert(name) {
                continue;
            }
            for (desc, v) in lines {
                let before = ids.len();
                for id in split(v, ',').into_iter().skip(1) {
                    let id = expand(id, &sec).to_uppercase();
                    if id.contains('\\') {
                        archs.insert(a.to_string());
                        push_new(&mut inf.hardware_ids, &mut ids, id);
                    }
                }
                if ids.len() > before {
                    push_new(&mut inf.names, &mut names, expand(desc, &sec));
                }
            }
        }
    }
    inf.architectures = archs.into_iter().collect();
    inf
}

/// Read a package's INF files (name and content) as one driver. `None` without any.
///
/// Extension and software component INFs add to a driver and carry versions of their own, so they
/// only count when there is nothing else; of INFs with different versions, those with the version
/// of the one with the most hardware IDs count, since a driver has one version here.
pub fn package<'a>(files: impl IntoIterator<Item = (&'a str, &'a [u8])>) -> Option<DriverPackage> {
    let infs: Vec<Inf> = files.into_iter().map(|(n, b)| parse(n, b)).collect();
    let add_on = |i: &Inf| {
        i.class.as_deref().is_some_and(|c| {
            c.eq_ignore_ascii_case("Extension") || c.eq_ignore_ascii_case("SoftwareComponent")
        })
    };
    let main = infs.iter().max_by_key(|i| {
        (
            !add_on(i) && !i.hardware_ids.is_empty(),
            i.hardware_ids.len(),
        )
    })?;
    let (mut ids, mut names, mut archs) = (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
    let mut p = DriverPackage {
        class: main.class.clone(),
        provider: main.provider.clone(),
        version: main.version.clone(),
        date: main.date.clone(),
        infs: infs.iter().map(|i| i.file.clone()).collect(),
        ..Default::default()
    };
    let mut called = vec![];
    for i in std::iter::once(main).chain(infs.iter().filter(|i| !std::ptr::eq(*i, main))) {
        if i.version != main.version || add_on(i) != add_on(main) {
            continue;
        }
        archs.extend(i.architectures.iter().cloned());
        for id in &i.hardware_ids {
            push_new(&mut p.hardware_ids, &mut ids, id.clone());
        }
        for n in &i.names {
            push_new(&mut called, &mut names, n.clone());
        }
    }
    p.architectures = archs.into_iter().collect();
    p.title = match (&called[..], &p.provider, &p.class) {
        ([one], _, _) => Some(one.clone()),
        (_, Some(a), Some(c)) => Some(format!("{a} {c} driver")),
        (_, Some(a), None) => Some(format!("{a} driver")),
        _ => None,
    };
    Some(p)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NET: &str = r#"; Intel sample, written for this test
[Version]
Signature   = "$Windows NT$"
Class       = Net ; the class
ClassGUID   = {4d36e972-e325-11ce-bfc1-08002be10318}
Provider    = %Intel%
DriverVer   = 02/08/2026,12.19.2.68

[Manufacturer]
%Intel% = Intel, NTamd64.10.0, NTamd64.10.0.1, NTarm64.10.0

[Intel]
; nothing for 32-bit

[Intel.NTamd64.10.0.1]
%E15BB.Desc% = E15BB.Install, PCI\VEN_8086&DEV_15BB
%E15BC.Desc% = E15BC.Install, \
    pci\ven_8086&dev_15bc, "PCI\VEN_8086&DEV_15BB"

[Intel.NTia64]
%E15BB.Desc% = X, PCI\VEN_0000&DEV_0000

[Strings]
Intel      = "Intel; Corporation"
E15BB.Desc = "Ethernet Connection (7) I219-LM"
E15BC.Desc = "Ethernet Connection (7) I219-V"
"#;

    #[test]
    fn reads_an_inf() {
        let i = parse("e1d.inf", NET.as_bytes());
        assert_eq!(i.class.as_deref(), Some("Net"));
        assert_eq!(i.provider.as_deref(), Some("Intel; Corporation"));
        assert_eq!(i.version.as_deref(), Some("12.19.2.68"));
        assert_eq!(i.date.as_deref(), Some("2026-02-08"));
        assert_eq!(i.architectures, ["AMD64"]);
        assert_eq!(
            i.hardware_ids,
            [r"PCI\VEN_8086&DEV_15BB", r"PCI\VEN_8086&DEV_15BC"]
        );
        assert_eq!(i.names.len(), 2);
        // The same file as Windows usually has it: UTF-16 with a byte order mark.
        let mut utf16 = vec![0xff, 0xfe];
        utf16.extend(
            NET.replace('\n', "\r\n")
                .encode_utf16()
                .flat_map(u16::to_le_bytes),
        );
        assert_eq!(parse("e1d.inf", &utf16), i);
    }

    #[test]
    fn a_package_is_its_main_driver() {
        let ext = "[Version]\nClass=Extension\nProvider=Maker\nDriverVer=01/01/2026,3.0\n[Manufacturer]\nM=M,NTamd64\n[M.NTamd64]\nA=A,PCI\\VEN_1&DEV_1\nB=A,PCI\\VEN_1&DEV_2\nC=A,PCI\\VEN_1&DEV_3\n";
        let p = package([("ext.inf", ext.as_bytes()), ("e1d.inf", NET.as_bytes())]).unwrap();
        assert_eq!(p.version.as_deref(), Some("12.19.2.68"));
        assert_eq!(p.hardware_ids.len(), 2);
        assert_eq!(p.title.as_deref(), Some("Intel; Corporation Net driver"));
        assert_eq!(p.infs, ["ext.inf", "e1d.inf"]);
        // Alone, the extension is the driver; one name is used as the title.
        assert_eq!(
            package([("ext.inf", ext.as_bytes())])
                .unwrap()
                .hardware_ids
                .len(),
            3
        );
        assert!(package([]).is_none());
    }

    #[test]
    fn odd_files_never_fail() {
        for s in [
            "",
            "[",
            "[]",
            "[version]\nDriverVer",
            "[version]\nDriverVer=x,y\nProvider=%",
            "=\n%%=%%",
            "[manufacturer]\na=,\n[]\n=,,\\",
        ] {
            let i = parse("x.inf", s.as_bytes());
            assert!(i.version.is_none() && i.hardware_ids.is_empty(), "{s}");
        }
        parse("x.inf", &[0xff, 0xfe, 0x41]);
        parse("x.inf", &[0xe9, 0x80, b'[']);
    }
}
