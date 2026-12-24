// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Ranking feed packages against an app found on devices (PLAN.md, "Installed apps linked to
//! feed packages"). Installed names carry versions, architectures and editions ("7-Zip 24.08
//! (x64)", "Mozilla Firefox (x64 en-US)"); package names don't, so both are reduced to words first.

use crate::FeedPackage;
use std::collections::BTreeSet;

/// Words that say nothing about which app it is.
const NOISE: &[&str] = &[
    "x64",
    "x86",
    "64",
    "32",
    "bit",
    "64-bit",
    "32-bit",
    "amd64",
    "arm64",
    "win64",
    "win32",
    "en",
    "us",
    "en-us",
    "setup",
    "installer",
    "install",
    "version",
    "the",
    "for",
    "and",
    "edition",
    "inc",
    "ltd",
    "llc",
    "gmbh",
    "corporation",
    "corp",
    "co",
    "foundation",
    "project",
    "team",
];

/// Lower-case words of a name without versions, architectures and filler.
pub fn words(s: &str) -> BTreeSet<String> {
    s.to_lowercase()
        .split(|c: char| !(c.is_alphanumeric() || c == '+' || c == '#'))
        .filter(|w| !w.is_empty())
        .filter(|w| !NOISE.contains(w))
        // Version and build numbers ("24", "08"); "7zip" stays.
        .filter(|w| !w.chars().all(|c| c.is_ascii_digit()))
        .map(str::to_string)
        .collect()
}

/// Legal forms, which winget leaves out of a publisher's name too.
const LEGAL: &[&str] = &[
    "ab",
    "ag",
    "aps",
    "as",
    "bv",
    "co",
    "company",
    "corp",
    "corporation",
    "gmbh",
    "holding",
    "holdings",
    "inc",
    "incorporated",
    "kg",
    "limited",
    "llc",
    "lp",
    "ltd",
    "ltda",
    "mbh",
    "nv",
    "oy",
    "plc",
    "pty",
    "sa",
    "sarl",
    "sl",
    "spa",
    "srl",
    "sro",
];

/// Words of a maker's name that many makers share.
const COMMON: &[&str] = &[
    "by",
    "community",
    "contributors",
    "developer",
    "developers",
    "development",
    "digital",
    "group",
    "international",
    "labs",
    "media",
    "of",
    "open",
    "organization",
    "publisher",
    "software",
    "solutions",
    "source",
    "studio",
    "studios",
    "systems",
    "tech",
    "technologies",
    "technology",
];

/// A maker's name as winget's index keeps it: lower-case letters and digits, without the legal
/// form ("Learning Machines LLC" -> "learningmachines").
pub fn maker_key(s: &str) -> String {
    let lower = s.to_lowercase();
    let words: Vec<&str> = lower
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .collect();
    let bare: String = words
        .iter()
        .filter(|w| !LEGAL.contains(w))
        .copied()
        .collect();
    if bare.is_empty() {
        words.concat()
    } else {
        bare
    }
}

/// Whether two apps come from the same maker, by any of the names each gives: the same name, or a
/// word of it that isn't a common one ("Mozilla" and "Mozilla Corporation"). `None` when one of
/// them names no maker.
pub fn same_maker<A: AsRef<str>, B: AsRef<str>>(a: &[A], b: &[B]) -> Option<bool> {
    let telling = |s: &str| -> BTreeSet<String> {
        words(s)
            .into_iter()
            .filter(|w| !COMMON.contains(&w.as_str()) && !LEGAL.contains(&w.as_str()))
            .collect()
    };
    let named = |l: Vec<&str>| -> Vec<(String, BTreeSet<String>)> {
        l.into_iter()
            .map(|s| (maker_key(s), telling(s)))
            .filter(|(k, _)| !k.is_empty())
            .collect()
    };
    let a = named(a.iter().map(AsRef::as_ref).collect());
    let b = named(b.iter().map(AsRef::as_ref).collect());
    if a.is_empty() || b.is_empty() {
        return None;
    }
    Some(
        a.iter()
            .any(|(ka, wa)| b.iter().any(|(kb, wb)| ka == kb || !wa.is_disjoint(wb))),
    )
}

fn jaccard(a: &BTreeSet<String>, b: &BTreeSet<String>) -> f64 {
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    a.intersection(b).count() as f64 / a.union(b).count() as f64
}

/// `VisualStudioCode` → `Visual Studio Code` (winget ids).
fn split_camel(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    let mut prev_lower = false;
    for c in s.chars() {
        if c.is_uppercase() && prev_lower {
            out.push(' ');
        }
        prev_lower = c.is_lowercase() || c.is_ascii_digit();
        out.push(c);
    }
    out
}

/// 0–100: how likely `pkg` is the app installed as `name` by `publisher`.
pub fn score(name: &str, publisher: Option<&str>, pkg: &FeedPackage) -> u32 {
    let pub_words = publisher.map(words).unwrap_or_default();
    let want = words(name);
    // Installed names often start with the publisher ("Microsoft Visual Studio Code").
    let want_bare: BTreeSet<String> = want.difference(&pub_words).cloned().collect();
    let mut by_name = words(&pkg.name);
    by_name.remove("portable");
    // A package id such as `7zip.install` or `Microsoft.VisualStudioCode` is also evidence.
    let mut by_id = words(&split_camel(&pkg.id).replace(['.', '-', '_'], " "));
    by_id.remove("portable");
    let mut sim: f64 = 0.0;
    let mut subset = false;
    for w in [&want, &want_bare] {
        if w.is_empty() {
            continue;
        }
        for have in [&by_name, &by_id] {
            sim = sim.max(jaccard(w, have));
            // Every installed word found in the package: a strong sign (e.g. "notepad++").
            subset |= w.is_subset(have);
        }
    }
    let mut s = sim * 70.0;
    if subset {
        s += 15.0;
    }
    if let Some(q) = pkg.publisher.as_deref() {
        let q = words(q);
        if !pub_words.is_empty() && !pub_words.is_disjoint(&q) {
            s += 15.0;
        }
    }
    // Portable and "virtual" packages rarely match what an installer put in Programs and Features.
    let id = pkg.id.to_ascii_lowercase();
    if id.ends_with(".portable") || id.ends_with(".commandline") {
        s -= 10.0;
    }
    // Chocolatey keeps retired packages with "[Deprecated]" in the title.
    if pkg.name.to_ascii_lowercase().contains("deprecated") {
        s -= 30.0;
    }
    s.clamp(0.0, 100.0).round() as u32
}

/// Rank packages, best first, dropping those that share nothing with the name.
pub fn rank(
    name: &str,
    publisher: Option<&str>,
    pkgs: Vec<FeedPackage>,
) -> Vec<(FeedPackage, u32)> {
    let mut v: Vec<(FeedPackage, u32)> = pkgs
        .into_iter()
        .map(|p| {
            let s = score(name, publisher, &p);
            (p, s)
        })
        .filter(|(_, s)| *s > 0)
        .collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.id.cmp(&b.0.id)));
    v
}

/// What to search a feed for: the installed name without versions and architectures.
pub fn query_for(name: &str) -> String {
    let w: Vec<String> = name
        .split_whitespace()
        .map(|w| w.trim_matches(|c: char| c == '(' || c == ')' || c == '[' || c == ']'))
        .filter(|w| !w.is_empty())
        // Version numbers such as 24.08 or 1.2.3-beta.
        .filter(|w| !(w.chars().next().is_some_and(|c| c.is_ascii_digit()) && w.contains('.')))
        .filter(|w| !w.chars().all(|c| c.is_ascii_digit()))
        .filter(|w| !NOISE.contains(&w.to_lowercase().as_str()))
        .map(str::to_string)
        .take(4)
        .collect();
    if w.is_empty() {
        name.chars().take(100).collect()
    } else {
        w.join(" ")
    }
}

/// The winget community repository can only be looked up by exact id (`Publisher.App`), so
/// guess a few from the installed name and publisher: `Mozilla.Firefox`, `Notepad++.Notepad++`,
/// `Microsoft.VisualStudioCode`, `7zip.7zip`. At most six, best guesses first.
pub fn winget_candidates(name: &str, publisher: Option<&str>) -> Vec<String> {
    let title = |w: &str| {
        let mut c = w.chars();
        c.next()
            .map(|f| f.to_uppercase().collect::<String>() + c.as_str())
            .unwrap_or_default()
    };
    let keep = |c: char| c.is_alphanumeric() || c == '+' || c == '-';
    let clean: Vec<String> = query_for(name)
        .split_whitespace()
        .map(|w| w.trim_matches(|c: char| !keep(c)).to_string())
        .filter(|w| !w.is_empty())
        .collect();
    if clean.is_empty() {
        return vec![];
    }
    let joined: String = clean.iter().map(|w| title(&w.replace('-', ""))).collect();
    let lower: String = clean
        .iter()
        .map(|w| w.replace('-', ""))
        .collect::<String>()
        .to_lowercase();
    let rest: String = clean
        .iter()
        .skip(1)
        .map(|w| title(&w.replace('-', "")))
        .collect();
    let mut pubs: Vec<String> = Vec::new();
    if let Some(first) = publisher.and_then(|p| p.split_whitespace().next()) {
        pubs.push(title(first.trim_matches(|c: char| !keep(c))));
    }
    // The name's first word is often the publisher too ("Mozilla Firefox").
    pubs.push(title(&clean[0].replace('-', "")));
    let mut out: Vec<String> = Vec::new();
    let mut add = |s: String| {
        let ok = !s.starts_with('.') && !s.ends_with('.');
        if ok && !out.contains(&s) {
            out.push(s);
        }
    };
    for p in &pubs {
        if !rest.is_empty() {
            add(format!("{p}.{rest}"));
        }
        add(format!("{p}.{joined}"));
    }
    add(format!("{joined}.{joined}"));
    add(format!("{lower}.{lower}"));
    out.truncate(6);
    out
}

/// The media type of an icon file, judged by its first bytes; only raster formats a browser
/// shows safely (never SVG, which can carry script).
pub fn icon_type(b: &[u8]) -> Option<&'static str> {
    if b.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("image/png")
    } else if b.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some("image/jpeg")
    } else if b.starts_with(b"GIF87a") || b.starts_with(b"GIF89a") {
        Some("image/gif")
    } else if b.len() > 12 && b.starts_with(b"RIFF") && &b[8..12] == b"WEBP" {
        Some("image/webp")
    } else if b.starts_with(&[0, 0, 1, 0]) {
        Some("image/x-icon")
    } else {
        None
    }
}

/// The shorter side of a raster icon in pixels, from its header alone (nothing is decoded). Of an
/// .ico the largest picture. `None` when the header doesn't say.
pub fn icon_px(b: &[u8]) -> Option<u32> {
    let le = |i: usize| Some(u32::from(u16::from_le_bytes([*b.get(i)?, *b.get(i + 1)?])));
    let be = |i: usize| Some(u32::from(u16::from_be_bytes([*b.get(i)?, *b.get(i + 1)?])));
    let (w, h) = match icon_type(b)? {
        "image/png" => {
            let at = |i: usize| Some(u32::from_be_bytes(b.get(i..i + 4)?.try_into().ok()?));
            (b.get(12..16)? == b"IHDR").then_some(())?;
            (at(16)?, at(20)?)
        }
        "image/gif" => (le(6)?, le(8)?),
        "image/x-icon" => {
            // One byte a side; 0 stands for 256.
            let side = |i: usize| b.get(i).map(|v| if *v == 0 { 256 } else { u32::from(*v) });
            (0..le(4)? as usize)
                .map_while(|n| Some((side(6 + 16 * n)?, side(7 + 16 * n)?)))
                .max_by_key(|(w, h)| *w.min(h))?
        }
        "image/jpeg" => {
            let mut i = 2;
            loop {
                let marker = *b.get(i + 1)?;
                if b.get(i) != Some(&0xFF) {
                    return None;
                }
                match marker {
                    // Padding before a marker.
                    0xFF => i += 1,
                    // The frame header; C4, C8 and CC are something else.
                    0xC0..=0xCF if !matches!(marker, 0xC4 | 0xC8 | 0xCC) => {
                        break (be(i + 7)?, be(i + 5)?)
                    }
                    _ => i += 2 + be(i + 2)? as usize,
                }
            }
        }
        "image/webp" => match b.get(12..16)? {
            b"VP8X" => {
                let at = |i: usize| Some(le(i)? + (u32::from(*b.get(i + 2)?) << 16) + 1);
                (at(24)?, at(27)?)
            }
            b"VP8L" => {
                let v = u32::from_le_bytes(b.get(21..25)?.try_into().ok()?);
                ((v & 0x3FFF) + 1, (v >> 14 & 0x3FFF) + 1)
            }
            b"VP8 " => (le(26)? & 0x3FFF, le(28)? & 0x3FFF),
            _ => return None,
        },
        _ => return None,
    };
    Some(w.min(h)).filter(|px| *px > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn icon_sizes_from_headers() {
        let png = |w: u32, h: u32| {
            let mut b = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR".to_vec();
            b.extend(w.to_be_bytes());
            b.extend(h.to_be_bytes());
            b
        };
        assert_eq!(icon_px(&png(128, 96)), Some(96));
        assert_eq!(icon_px(&png(0, 96)), None);
        assert_eq!(icon_px(&png(128, 96)[..20]), None);
        assert_eq!(icon_px(b"GIF89a\x30\0\x20\0"), Some(32));
        // 16, 256 (0) and 48 pixels: the largest counts; a list cut short gives what is there.
        let mut ico = vec![0, 0, 1, 0, 3, 0];
        for side in [16u8, 0, 48] {
            ico.extend([side, side]);
            ico.extend([0; 14]);
        }
        assert_eq!(icon_px(&ico), Some(256));
        assert_eq!(icon_px(&ico[..22]), Some(16));
        assert_eq!(icon_px(&[0, 0, 1, 0, 0, 0]), None);
        // An APP0 segment, padding, then the frame: 40 high, 60 wide.
        let jpeg = b"\xFF\xD8\xFF\xE0\0\x04ab\xFF\xFF\xC2\0\x0B\x08\0\x28\0\x3C";
        assert_eq!(icon_px(jpeg), Some(40));
        assert_eq!(icon_px(&jpeg[..12]), None);
        let mut webp = b"RIFF\0\0\0\0WEBPVP8X\x0A\0\0\0\0\0\0\0".to_vec();
        webp.extend([0x7F, 0, 0, 0x3F, 0, 0]);
        assert_eq!(icon_px(&webp), Some(64));
        let mut webp = b"RIFF\0\0\0\0WEBPVP8L\0\0\0\0\x2F".to_vec();
        webp.extend((47u32 | 23 << 14).to_le_bytes());
        assert_eq!(icon_px(&webp), Some(24));
        assert_eq!(icon_px(b"<svg>"), None);
    }

    #[test]
    fn makers_are_compared_by_name_not_by_legal_form() {
        assert_eq!(maker_key("Learning Machines LLC"), "learningmachines");
        assert_eq!(maker_key("Igor Pavlov"), "igorpavlov");
        assert_eq!(maker_key("SA"), "sa");
        let none: [&str; 0] = [];
        for (a, b, want) in [
            // winget's own key for the publisher the installer writes.
            ("Learning Machines LLC", "learningmachines", Some(true)),
            ("Mozilla", "Mozilla Corporation", Some(true)),
            ("storytold", "learningmachines", Some(false)),
            // A word many makers share says nothing.
            ("Acme Software", "Best Software", Some(false)),
            ("MyDM contributors", "GIMP contributors", Some(false)),
            ("", "Mozilla", None),
        ] {
            assert_eq!(same_maker(&[a], &[b]), want, "{a} / {b}");
        }
        assert_eq!(
            same_maker(&["ArtCraft", "learningmachines"], &["Learning Machines"]),
            Some(true)
        );
        assert_eq!(same_maker(&none, &["Mozilla"]), None);
    }

    fn pkg(id: &str, name: &str, publisher: Option<&str>) -> FeedPackage {
        FeedPackage {
            id: id.into(),
            name: name.into(),
            latest_version: None,
            publisher: publisher.map(str::to_string),
            description: None,
        }
    }

    #[test]
    fn installed_names_match_their_packages() {
        assert_eq!(query_for("7-Zip 24.08 (x64)"), "7-Zip");
        assert_eq!(query_for("Mozilla Firefox (x64 en-US)"), "Mozilla Firefox");
        assert_eq!(query_for("Notepad++ (64-bit x64)"), "Notepad++");
        let r = rank(
            "7-Zip 24.08 (x64)",
            Some("Igor Pavlov"),
            vec![
                pkg("7zip.portable", "7-Zip (Portable)", Some("Igor Pavlov")),
                pkg("7zip.install", "7-Zip (Install)", Some("Igor Pavlov")),
                pkg("peazip", "PeaZip", None),
            ],
        );
        assert_eq!(r[0].0.id, "7zip.install");
        assert!(r[0].1 > r[1].1);
        assert!(r.iter().all(|(p, _)| p.id != "peazip"));
        let r = rank(
            "Notepad++ (64-bit x64)",
            Some("Notepad++ Team"),
            vec![
                pkg("Notepad++.Notepad++", "Notepad++", Some("Notepad++ Team")),
                pkg("notepadplusplus.install", "Notepad++ (Install)", None),
            ],
        );
        assert!(r[0].1 >= 85, "{r:?}");
        assert!(rank(
            "Visual Studio Code",
            None,
            vec![pkg("vlc", "VLC media player", None)]
        )
        .is_empty());
    }

    #[test]
    fn winget_ids_and_publisher_prefixes() {
        let r = rank(
            "Microsoft Visual Studio Code",
            Some("Microsoft Corporation"),
            vec![
                pkg(
                    "vscode-mssql",
                    "Visual Studio Code Microsoft SQL Server Extension",
                    Some("Microsoft"),
                ),
                pkg(
                    "Microsoft.VisualStudioCode",
                    "Microsoft.VisualStudioCode",
                    Some("Microsoft"),
                ),
                pkg("vscode", "Visual Studio Code", Some("Microsoft")),
                pkg(
                    "VisualStudioCode",
                    "[Deprecated] Visual Studio Code",
                    Some("Microsoft"),
                ),
            ],
        );
        assert_ne!(r[0].0.id, "vscode-mssql", "{r:?}");
        assert!(
            r.iter().find(|x| x.0.id == "vscode-mssql").unwrap().1 < r[1].1,
            "{r:?}"
        );
        assert!(r[0].1 >= 90, "{r:?}");
        assert!(r.iter().find(|x| x.0.id == "VisualStudioCode").unwrap().1 < r[0].1);
    }

    #[test]
    fn icons_by_their_bytes() {
        assert_eq!(icon_type(b"\x89PNG\r\n\x1a\n...."), Some("image/png"));
        assert_eq!(icon_type(&[0, 0, 1, 0, 1, 0]), Some("image/x-icon"));
        assert_eq!(icon_type(b"<svg xmlns=..."), None);
        assert_eq!(icon_type(b"<html>"), None);
    }

    #[test]
    fn winget_ids_guessed_from_names() {
        let c = winget_candidates("Mozilla Firefox (x64 en-US)", Some("Mozilla"));
        assert!(c.contains(&"Mozilla.Firefox".to_string()), "{c:?}");
        let c = winget_candidates(
            "Microsoft Visual Studio Code",
            Some("Microsoft Corporation"),
        );
        assert!(
            c.contains(&"Microsoft.VisualStudioCode".to_string()),
            "{c:?}"
        );
        let c = winget_candidates("Notepad++ (64-bit x64)", Some("Notepad++ Team"));
        assert!(c.contains(&"Notepad++.Notepad++".to_string()), "{c:?}");
        let c = winget_candidates("7-Zip 24.08 (x64 edition)", Some("Igor Pavlov"));
        assert!(c.contains(&"7zip.7zip".to_string()), "{c:?}");
        assert!(c.len() <= 6);
    }
}
