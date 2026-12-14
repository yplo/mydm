// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Everything a Linux package needs (docs/design/app-dependencies.md "Linux packages"): from the
//! signed indexes of the app's repository and of the distribution release it is for, the packages
//! it depends on, what those depend on, and so on, so a device can install the app offline.
//!
//! Choices follow apt and dnf: the first alternative that exists, a package of that name before
//! one that only provides it, the newest version. Conflicts aren't judged here: the device's
//! package manager checks the transaction.

use crate::{apt, join, rpm, FeedKind};
use mdm_core::linux_pkg::{compare, Need, Style, MAX_MEMBERS};
use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap, HashSet};

/// One package of one repository.
#[derive(Debug, Clone, Copy)]
pub struct Package<'a> {
    /// Which repository (the caller's numbering, the app's own first).
    pub repo: usize,
    pub name: &'a str,
    pub version: &'a str,
    /// Path below the repository.
    pub file: &'a str,
    pub size: u64,
    pub sha256: Option<&'a str>,
    /// apt: `Depends`; rpm: one requirement per line.
    needs: &'a str,
    provides: &'a str,
    /// Every installation of the distribution has it.
    base: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Found<'a> {
    pub repo: usize,
    pub name: &'a str,
    pub version: &'a str,
    pub file: &'a str,
    pub size: u64,
    pub sha256: &'a str,
    pub needed_by: BTreeMap<String, Need>,
}

#[derive(Debug, Default, PartialEq)]
pub struct Closure<'a> {
    pub packages: Vec<Found<'a>>,
    /// Needs no repository provides.
    pub missing: Vec<String>,
    /// More than [`MAX_MEMBERS`]: not usable as a set.
    pub too_many: bool,
}

/// The distribution release a repository is for: `noble` for the suites `noble`,
/// `noble-updates`, …; `el9`, `f45` from the address of an rpm repository. `None` where it isn't
/// for one release (a vendor's `stable`).
pub fn release(kind: FeedKind, url: &str, options: &serde_json::Value) -> Option<String> {
    match kind {
        FeedKind::Apt => {
            let suite = options["suite"].as_str()?.to_ascii_lowercase();
            let stem = suite.split(['-', '/']).next()?.to_string();
            let general = [
                "stable",
                "testing",
                "unstable",
                "sid",
                "oldstable",
                "main",
                "release",
                "any",
                "all",
                "apt",
                "deb",
                "debian",
                "ubuntu",
                "nightly",
                "edge",
                "beta",
            ];
            (stem.len() > 2
                && stem.bytes().all(|b| b.is_ascii_lowercase())
                && !general.contains(&stem.as_str()))
            .then_some(stem)
        }
        FeedKind::Rpm => {
            let url = url.to_ascii_lowercase();
            let parts: Vec<&str> = url.split('/').filter(|p| !p.is_empty()).collect();
            let major = |p: &str| {
                let n = p
                    .strip_prefix("el")
                    .unwrap_or(p)
                    .split(['.', '-'])
                    .next()
                    .unwrap_or_default();
                (!n.is_empty() && n.len() <= 2 && n.bytes().all(|b| b.is_ascii_digit()))
                    .then(|| n.to_string())
            };
            let n = parts.iter().skip(2).find_map(|p| major(p))?;
            let has = |w: &str| parts.iter().any(|p| p.contains(w));
            let el = [
                "epel", "rocky", "alma", "rhel", "centos", "redhat", "oracle",
            ];
            if el.iter().any(|w| has(w)) {
                Some(format!("el{n}"))
            } else if parts.iter().skip(2).any(|p| *p == "fedora") {
                Some(format!("f{n}"))
            } else {
                None
            }
        }
        _ => None,
    }
}

/// The address of a package file below a repository.
pub fn file_url(base: &str, file: &str) -> String {
    join(&(base.trim_end_matches('/').to_string() + "/"), file)
}

pub fn from_apt(repo: usize, i: &apt::Index) -> impl Iterator<Item = Package<'_>> {
    i.packages.iter().map(move |p| Package {
        repo,
        name: &p.package,
        version: &p.version,
        file: &p.filename,
        size: p.size,
        sha256: p.sha256.as_deref(),
        needs: p.depends.as_deref().unwrap_or(""),
        provides: p.provides.as_deref().unwrap_or(""),
        base: p.essential,
    })
}

pub fn from_rpm(repo: usize, i: &rpm::Index) -> impl Iterator<Item = Package<'_>> {
    i.packages.iter().map(move |p| Package {
        repo,
        name: &p.name,
        version: &p.version,
        file: &p.location,
        size: p.size,
        sha256: p.sha256.as_deref(),
        needs: &p.needs,
        provides: &p.provides,
        base: false,
    })
}

/// `name`, or `name` with a relation and a version.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Want<'a> {
    name: &'a str,
    bound: Option<(&'a str, &'a str)>,
}

impl Want<'_> {
    fn takes(&self, style: Style, version: Option<&str>) -> bool {
        let Some((op, want)) = self.bound else {
            return true;
        };
        // A package that is provided without a version doesn't meet a versioned need.
        let Some(v) = version else {
            return false;
        };
        let o = compare(style, v, want);
        match op {
            ">=" => o != Ordering::Less,
            "<=" => o != Ordering::Greater,
            ">" | ">>" => o == Ordering::Greater,
            "<" | "<<" => o == Ordering::Less,
            _ => o == Ordering::Equal,
        }
    }
}

/// `libc6 (>= 2.38)`, `python3:any`.
fn deb_want(s: &str) -> Option<Want<'_>> {
    let s = s.split('[').next()?.trim();
    let (name, rest) = match s.split_once('(') {
        Some((n, r)) => (n.trim(), Some(r.trim_end_matches(')').trim())),
        None => (s, None),
    };
    let name = name.split(':').next()?.trim();
    let bound = rest.and_then(|r| {
        let n = r.find(|c: char| !"<>=".contains(c))?;
        Some((&r[..n], r[n..].trim()))
    });
    (!name.is_empty()).then_some(Want { name, bound })
}

/// `foo >= 1.2`, `libx.so.1()(64bit)`, `/usr/bin/sh`.
fn rpm_want(s: &str) -> Option<Want<'_>> {
    let mut w = s.split_whitespace();
    let name = w.next()?;
    let bound = match (w.next(), w.next()) {
        (Some(op), Some(v)) => Some((op, v)),
        _ => None,
    };
    Some(Want { name, bound })
}

/// A package's needs: each one a list of alternatives.
fn needs<'a>(style: Style, p: &Package<'a>) -> Vec<Vec<Want<'a>>> {
    match style {
        Style::Deb => p
            .needs
            .split(',')
            .map(|c| c.split('|').filter_map(deb_want).collect::<Vec<_>>())
            .filter(|c| !c.is_empty())
            .collect(),
        Style::Rpm => p
            .needs
            .lines()
            .filter_map(|l| {
                let Some(rich) = l.strip_prefix('(') else {
                    return Some(vec![rpm_want(l)?]);
                };
                // `(a or b)` is a choice; `(a if b)` and the like depend on the device.
                let rich = rich.strip_suffix(')').unwrap_or(rich);
                if rich.contains(" if ") || rich.contains(" and ") || rich.contains(" unless ") {
                    return None;
                }
                Some(rich.split(" or ").filter_map(rpm_want).collect())
            })
            .collect(),
    }
}

fn provides<'a>(style: Style, p: &Package<'a>) -> Vec<(&'a str, Option<&'a str>)> {
    let one = |w: Want<'a>| (w.name, w.bound.map(|b| b.1));
    match style {
        Style::Deb => p
            .provides
            .split(',')
            .filter_map(deb_want)
            .map(one)
            .collect(),
        Style::Rpm => p.provides.lines().filter_map(rpm_want).map(one).collect(),
    }
}

/// What a device may have instead of `chosen` to meet this need: the other alternatives, and the
/// names that more packages than `chosen` provide.
fn others(
    style: Style,
    clause: &[Want],
    chosen: &str,
    by_name: &HashMap<&str, Vec<usize>>,
    by_cap: &HashMap<&str, Vec<(usize, Option<&str>)>>,
    all: &[Package],
) -> Vec<String> {
    clause
        .iter()
        // Only names are compared on the device, so a need for one exact version has no other.
        .filter(|w| w.bound.is_none_or(|(op, _)| op != "="))
        .filter(|w| {
            let provided = by_cap.get(w.name).is_some_and(|l| {
                l.iter()
                    .any(|(i, v)| all[*i].name != chosen && w.takes(style, *v))
            });
            provided || (w.name != chosen && by_name.contains_key(w.name))
        })
        .map(|w| w.name.to_string())
        .take(8)
        .collect()
}

/// What `name` in `version` from the first repository needs. `all`: the packages of every
/// repository that may be used.
pub fn closure<'a>(
    style: Style,
    name: &str,
    version: &str,
    all: impl Iterator<Item = Package<'a>>,
) -> Closure<'a> {
    let all: Vec<Package<'a>> = all.collect();
    let mut by_name: HashMap<&str, Vec<usize>> = HashMap::new();
    let mut by_cap: HashMap<&str, Vec<(usize, Option<&str>)>> = HashMap::new();
    for (i, p) in all.iter().enumerate() {
        by_name.entry(p.name).or_default().push(i);
        for (cap, v) in provides(style, p) {
            if cap != p.name {
                by_cap.entry(cap).or_default().push((i, v));
            }
        }
    }
    for l in by_name.values_mut() {
        l.sort_by(|a, b| {
            compare(style, all[*b].version, all[*a].version).then(all[*a].repo.cmp(&all[*b].repo))
        });
    }
    let mut out = Closure::default();
    let Some(&root) = by_name.get(name).and_then(|l| {
        l.iter()
            .filter(|i| all[**i].version == version)
            .min_by_key(|i| all[**i].repo)
    }) else {
        return out;
    };
    // Chosen package by name.
    let mut chosen: HashMap<&str, usize> = HashMap::from([(all[root].name, root)]);
    let mut order = vec![root];
    let mut needed_by: HashMap<&str, BTreeMap<String, Need>> = HashMap::new();
    let mut missing = HashSet::new();
    let mut at = 0;
    while at < order.len() {
        let p = all[order[at]];
        at += 1;
        for clause in needs(style, &p) {
            let has = |w: &Want<'a>| -> Option<usize> {
                let direct = chosen.get(w.name).copied();
                direct
                    .filter(|i| w.takes(style, Some(all[*i].version)))
                    .or_else(|| {
                        by_cap
                            .get(w.name)?
                            .iter()
                            .find(|(i, v)| {
                                chosen.get(all[*i].name).is_some_and(|c| c == i)
                                    && w.takes(style, *v)
                            })
                            .map(|(i, _)| *i)
                    })
            };
            let find = |w: &Want<'a>| -> Option<usize> {
                let named = by_name.get(w.name).and_then(|l| {
                    l.iter()
                        .find(|i| w.takes(style, Some(all[**i].version)))
                        .copied()
                });
                named.or_else(|| {
                    by_cap
                        .get(w.name)?
                        .iter()
                        .filter(|(_, v)| w.takes(style, *v))
                        .map(|(i, _)| *i)
                        // As dnf: the shortest name, then the newest.
                        .min_by(|a, b| {
                            let (x, y) = (&all[*a], &all[*b]);
                            (x.name.len(), x.name)
                                .cmp(&(y.name.len(), y.name))
                                .then_with(|| compare(style, y.version, x.version))
                                .then(x.repo.cmp(&y.repo))
                        })
                })
            };
            let hit = clause
                .iter()
                .find_map(|w| has(w).map(|i| (w, i)))
                .or_else(|| clause.iter().find_map(|w| find(w).map(|i| (w, i))));
            let Some((w, i)) = hit else {
                let text = match clause[0].bound {
                    Some((op, v)) => format!("{} {op} {v}", clause[0].name),
                    None => clause[0].name.to_string(),
                };
                if missing.insert(text.clone()) {
                    out.missing.push(text);
                }
                continue;
            };
            if all[i].base {
                continue;
            }
            // Only a need of the package itself says how old it may be.
            let min = w
                .bound
                .filter(|(op, _)| w.name == all[i].name && !op.starts_with('<'))
                .map(|b| b.1.to_string());
            if all[i].name != p.name {
                let or = others(style, &clause, all[i].name, &by_name, &by_cap, &all);
                let who = needed_by.entry(all[i].name).or_default();
                match who.get_mut(p.name) {
                    // Two needs of one package: only what meets both will do.
                    Some(n) => {
                        n.or.retain(|x| or.contains(x));
                        let old = n.at_least.take();
                        n.at_least = match (old, min) {
                            (Some(a), Some(b)) if compare(style, &b, &a).is_gt() => Some(b),
                            (a, b) => a.or(b),
                        };
                    }
                    None => {
                        who.insert(p.name.to_string(), Need { at_least: min, or });
                    }
                }
            }
            if !chosen.contains_key(all[i].name) {
                if order.len() > MAX_MEMBERS {
                    out.too_many = true;
                    return out;
                }
                chosen.insert(all[i].name, i);
                order.push(i);
            }
        }
    }
    for i in order.into_iter().skip(1) {
        let p = all[i];
        match p.sha256 {
            Some(sha256) if inside(p.file) => out.packages.push(Found {
                repo: p.repo,
                name: p.name,
                version: p.version,
                file: p.file,
                size: p.size,
                sha256,
                needed_by: needed_by.remove(p.name).unwrap_or_default(),
            }),
            _ => out.missing.push(p.name.to_string()),
        }
    }
    out
}

/// A file name that stays below its repository.
fn inside(file: &str) -> bool {
    let file = file.strip_prefix("./").unwrap_or(file);
    !file.contains("://") && !file.split('/').any(|s| s.is_empty() || s == "..")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn p<'a>(
        repo: usize,
        nv: (&'a str, &'a str),
        needs: &'a str,
        provides: &'a str,
    ) -> Package<'a> {
        Package {
            repo,
            name: nv.0,
            version: nv.1,
            file: "pool/x",
            size: 1,
            sha256: Some("aa"),
            needs,
            provides,
            base: nv.0 == "base-files",
        }
    }

    fn names(c: &Closure) -> Vec<String> {
        c.packages
            .iter()
            .map(|f| {
                let min = f.needed_by.values().find_map(|n| n.at_least.as_ref());
                let min = min.map(|m| format!(" >={m}")).unwrap_or_default();
                format!("{} {}{min}", f.name, f.version)
            })
            .collect()
    }

    #[test]
    fn debian_needs_of_needs() {
        let all = [
            p(
                0,
                ("app", "1.0-1"),
                "libx (>= 1.1), mta | postfix, base-files, gone (>= 2)",
                "",
            ),
            p(0, ("app", "0.9-1"), "", ""),
            p(1, ("libx", "1.1-1"), "liby:any", ""),
            p(2, ("libx", "1.2-1"), "liby:any (= 3), app", ""),
            p(1, ("liby", "3"), "libx", ""),
            p(1, ("exim", "4"), "", "mta"),
            p(1, ("postfix", "3"), "", "mta"),
            p(1, ("base-files", "1"), "", ""),
        ];
        let c = closure(Style::Deb, "app", "1.0-1", all.into_iter());
        assert_eq!(names(&c), ["libx 1.2-1 >=1.1", "exim 4", "liby 3 >=3"]);
        assert_eq!(c.packages[0].repo, 2);
        assert_eq!(c.missing, ["gone >= 2"]);
        let by = |n: usize, p: &str| c.packages[n].needed_by.get(p).map(|n| n.or.clone());
        assert_eq!(by(0, "app"), Some(vec![]));
        assert_eq!(by(0, "liby"), Some(vec![]));
        // Any mail server will do, postfix by its name too.
        assert_eq!(by(1, "app"), Some(vec!["mta".into(), "postfix".into()]));
        assert_eq!(by(2, "libx"), Some(vec![]));
        assert_eq!(by(2, "app"), None);
    }

    #[test]
    fn rpm_capabilities_files_and_choices() {
        let all = [
            p(
                0,
                ("app", "1.0-1.el9"),
                "libz.so.1()(64bit)\n/usr/bin/sh\nfoo >= 2\n(a or b)\n(c if d)",
                "",
            ),
            p(1, ("zlib", "1.2-1"), "", "libz.so.1()(64bit)"),
            p(1, ("bash", "5"), "", "/usr/bin/sh\n/usr/bin/bash"),
            p(1, ("foo", "1-1"), "", ""),
            p(1, ("foo", "2-1"), "", ""),
            p(1, ("b", "1-1"), "", ""),
        ];
        let c = closure(Style::Rpm, "app", "1.0-1.el9", all.into_iter());
        assert_eq!(names(&c), ["zlib 1.2-1", "bash 5", "foo 2-1 >=2", "b 1-1"]);
        assert!(c.missing.is_empty());
    }

    #[test]
    fn releases_from_feeds() {
        let apt = |s: &str| release(FeedKind::Apt, "https://x/", &json!({ "suite": s }));
        assert_eq!(apt("noble-updates").as_deref(), Some("noble"));
        assert_eq!(apt("bookworm").as_deref(), Some("bookworm"));
        assert_eq!(apt("stable"), None);
        assert_eq!(apt("./"), None);
        let rpm = |u: &str| release(FeedKind::Rpm, u, &json!({}));
        for (u, want) in [
            (
                "https://dl.rockylinux.org/pub/rocky/9/BaseOS/x86_64/os/",
                "el9",
            ),
            (
                "https://dl.fedoraproject.org/pub/epel/10/Everything/x86_64/",
                "el10",
            ),
            ("https://packages.microsoft.com/rhel/9/prod/", "el9"),
            (
                "https://dl.fedoraproject.org/pub/fedora/linux/updates/45/Everything/x86_64/",
                "f45",
            ),
        ] {
            assert_eq!(rpm(u).as_deref(), Some(want), "{u}");
        }
        assert_eq!(
            rpm("https://dl.google.com/linux/chrome/rpm/stable/x86_64/"),
            None
        );
    }
}
