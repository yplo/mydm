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
//!
//! Alpine asks for what packages provide (`so:libz.so.1`, `cmd:git`) more than for packages. Its
//! choices follow apk: the newest version of what is asked for, then the highest provider
//! priority; what packages provide without a version or a priority is for a person to choose, so
//! it is only named. A service's start scripts are a package of their own that comes with the
//! service where OpenRC is (`install_if`); other companions (documentation, translations, shell
//! completions) aren't brought along.

use crate::{alpine, apt, join, rpm, FeedKind};
use mdm_core::apk_pkg::{self, Dep};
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
    /// The checksum its index gives. For Alpine that is of a part of the file
    /// ([`alpine::Identity`]), not the SHA-256 of all of it.
    pub sha256: Option<&'a str>,
    /// apt: `Depends`; rpm: one requirement per line; Alpine: `D:`.
    needs: &'a str,
    provides: &'a str,
    /// Alpine: packages that bring this one along, and its rank among providers.
    install_if: &'a str,
    priority: u64,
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
    /// Only on devices that have these.
    pub only_with: Vec<String>,
}

/// What Alpine packages may ask of a device to come along, beside the packages of the set.
const SERVICES: &str = "openrc";
/// On every Alpine device.
const ALPINE_BASE: [&str; 8] = [
    "alpine-baselayout",
    "alpine-baselayout-data",
    "alpine-keys",
    "alpine-release",
    "apk-tools",
    "busybox",
    "busybox-binsh",
    "musl",
];

#[derive(Debug, Default, PartialEq)]
pub struct Closure<'a> {
    pub packages: Vec<Found<'a>>,
    /// Needs no repository provides.
    pub missing: Vec<String>,
    /// More than [`MAX_MEMBERS`]: not usable as a set.
    pub too_many: bool,
}

/// The distribution release a repository is for: `noble` for the suites `noble`,
/// `noble-updates`, …; `el9`, `f45` from the address of an rpm repository; `alpine3.23`,
/// `alpine-edge` from an Alpine one (`…/v3.23/main`). `None` where it isn't for one release (a
/// vendor's `stable`).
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
        FeedKind::Alpine => url.to_ascii_lowercase().split('/').skip(3).find_map(|p| {
            if p == "edge" {
                return Some("alpine-edge".to_string());
            }
            let (major, minor) = p.strip_prefix('v')?.split_once('.')?;
            let number = |n: &str| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit());
            (number(major) && number(minor)).then(|| format!("alpine{major}.{minor}"))
        }),
        _ => None,
    }
}

/// An Alpine address that is another release every half year: nothing can be kept for one.
pub fn moving_release(kind: FeedKind, url: &str) -> bool {
    kind == FeedKind::Alpine
        && url
            .to_ascii_lowercase()
            .split('/')
            .any(|p| p == "latest-stable")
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
        install_if: "",
        priority: 0,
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
        install_if: "",
        priority: 0,
        base: false,
    })
}

pub fn from_alpine(repo: usize, i: &alpine::Index) -> impl Iterator<Item = Package<'_>> {
    i.packages.iter().map(move |p| Package {
        repo,
        name: &p.name,
        version: &p.version,
        file: &p.file,
        size: p.size,
        sha256: p.identity.as_ref().map(|i| i.hex.as_str()),
        needs: &p.needs,
        provides: &p.provides,
        install_if: &p.install_if,
        priority: p.provider_priority,
        base: ALPINE_BASE.contains(&p.name.as_str()),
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
        if style == Style::Apk {
            return apk_pkg::takes(op, want, v);
        }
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

/// Alpine's list: `so:libz.so.1 name>=1.2 !conflict`.
fn apk_wants(s: &str) -> impl Iterator<Item = Want<'_>> {
    s.split_whitespace()
        .filter_map(Dep::parse)
        .filter(|d| !d.conflict)
        .map(|d| Want {
            name: d.name,
            bound: d.bound,
        })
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
        Style::Apk => apk_wants(p.needs).map(|w| vec![w]).collect(),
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
        Style::Apk => apk_wants(p.provides).map(one).collect(),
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

/// Note what `by` needs of a package (apt and rpm).
fn needed(
    who: &mut BTreeMap<String, Need>,
    by: &str,
    style: Style,
    w: &Want,
    or: Vec<String>,
    itself: bool,
) {
    // Only a need of the package itself says how old it may be.
    let min = w
        .bound
        .filter(|(op, _)| itself && !op.starts_with('<'))
        .map(|b| b.1.to_string());
    match who.get_mut(by) {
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
            let need = Need {
                at_least: min,
                or,
                ..Default::default()
            };
            who.insert(by.to_string(), need);
        }
    }
}

/// The package apk would take for a need: the newest version of what is asked for, then the
/// highest priority.
fn apk_choice(
    w: &Want,
    by_name: &HashMap<&str, Vec<usize>>,
    by_cap: &HashMap<&str, Vec<(usize, Option<&str>)>>,
    all: &[Package],
) -> Option<usize> {
    let named = by_name.get(w.name).into_iter().flatten();
    let named = named.map(|i| (*i, Some(all[*i].version)));
    let caps = by_cap.get(w.name).into_iter().flatten().copied();
    named
        .chain(caps.filter(|(i, v)| v.is_some() || all[*i].priority > 0))
        .filter(|(_, v)| w.takes(Style::Apk, *v))
        .max_by(|(a, va), (b, vb)| {
            let (x, y) = (&all[*a], &all[*b]);
            let same = x.name == y.name;
            let provided = match (va, vb) {
                (Some(m), Some(n)) => apk_pkg::compare(m, n),
                _ => va.is_some().cmp(&vb.is_some()),
            };
            provided
                .then_with(|| match same {
                    true => apk_pkg::compare(x.version, y.version),
                    false => x.priority.cmp(&y.priority),
                })
                // The app's own repository first.
                .then(y.repo.cmp(&x.repo))
                .then(y.name.cmp(x.name))
        })
        .map(|(i, _)| i)
}

/// A start-script package (`install_if`) of what is chosen: who it belongs to, or `None` when
/// something else has to be there too.
fn comes_with<'a>(
    p: &Package<'a>,
    chosen: &HashMap<&str, usize>,
    all: &[Package<'a>],
) -> Option<Vec<&'a str>> {
    let mut owners = Vec::new();
    let mut service = false;
    for d in p.install_if.split_whitespace().map(Dep::parse) {
        let d = d.filter(|d| !d.conflict)?;
        match chosen.get(d.name) {
            Some(i) if d.takes(Some(all[*i].version)) => owners.push(all[*i].name),
            _ if d.name == SERVICES => service = true,
            _ => return None,
        }
    }
    (service && !owners.is_empty()).then_some(owners)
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
    let companions: Vec<usize> = (0..all.len())
        .filter(|i| !all[*i].install_if.is_empty())
        .collect();
    let mut services: HashSet<&str> = HashSet::new();
    let mut at = 0;
    loop {
        if at == order.len() {
            // Start scripts of the services chosen so far, which may need packages again.
            for &i in &companions {
                let p = &all[i];
                if chosen.contains_key(p.name) {
                    continue;
                }
                let Some(owners) = comes_with(p, &chosen, &all) else {
                    continue;
                };
                let own = Need {
                    asks: vec![format!("{}={}", p.name, p.version)],
                    ..Default::default()
                };
                let who = needed_by.entry(p.name).or_default();
                who.extend(owners.iter().map(|o| (o.to_string(), own.clone())));
                services.insert(p.name);
                chosen.insert(p.name, i);
                order.push(i);
            }
            if at == order.len() {
                break;
            }
        }
        if order.len() > MAX_MEMBERS + 1 {
            out.too_many = true;
            return out;
        }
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
                if style == Style::Apk {
                    return apk_choice(w, &by_name, &by_cap, &all);
                }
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
            if style == Style::Apk {
                // The device looks at what it has for the need as it is written.
                if all[i].name != p.name {
                    let (op, v) = w.bound.unwrap_or(("", ""));
                    let ask = format!("{}{op}{v}", w.name);
                    let who = needed_by.entry(all[i].name).or_default();
                    let asks = &mut who.entry(p.name.to_string()).or_default().asks;
                    if !asks.contains(&ask) {
                        asks.push(ask);
                    }
                }
            } else if all[i].name != p.name {
                needed(
                    needed_by.entry(all[i].name).or_default(),
                    p.name,
                    style,
                    w,
                    others(style, &clause, all[i].name, &by_name, &by_cap, &all),
                    w.name == all[i].name,
                );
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
                only_with: match services.contains(p.name) {
                    true => vec![SERVICES.into()],
                    false => vec![],
                },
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
            install_if: "",
            priority: 0,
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
        let apk = |u: &str| release(FeedKind::Alpine, u, &json!({}));
        let cdn = "https://dl-cdn.alpinelinux.org/alpine";
        assert_eq!(
            apk(&format!("{cdn}/v3.23/main")).as_deref(),
            Some("alpine3.23")
        );
        assert_eq!(
            apk(&format!("{cdn}/edge/community/")).as_deref(),
            Some("alpine-edge")
        );
        assert_eq!(apk(&format!("{cdn}/latest-stable/main")), None);
        assert!(moving_release(
            FeedKind::Alpine,
            &format!("{cdn}/latest-stable/main")
        ));
        assert_eq!(apk("https://packages.example/alpine/v1/apk"), None);
    }

    /// Alpine packages as an index has them.
    fn apk(records: &str) -> alpine::Index {
        let options = alpine::options(&json!({"architecture": "x86_64", "trusted": true})).unwrap();
        let mut packages = alpine::parse_apkindex(records, &options.architecture);
        for p in &mut packages {
            p.file = alpine::file_path("${name}-${version}.apk", p).unwrap();
            p.identity = Some(alpine::Identity {
                algorithm: "sha1".into(),
                hex: "ab".repeat(20),
            });
        }
        alpine::Index {
            packages,
            ..Default::default()
        }
    }

    #[test]
    fn alpine_asks_for_what_packages_provide() {
        let own = apk(
            "P:app\nV:1.0-r0\nA:x86_64\nD:so:libc.musl-x86_64.so.1 so:libz.so.1 zlib>=1.3 cmd:tool mta gone~2 !old\n\n\
             P:app-openrc\nV:1.0-r0\nA:noarch\ni:app=1.0-r0 openrc\nD:helper\n\n\
             P:app-doc\nV:1.0-r0\nA:noarch\ni:app=1.0-r0 docs\n\n",
        );
        let main = apk(
            "P:musl\nV:1.2.5-r21\nA:x86_64\np:so:libc.musl-x86_64.so.1=1\n\n\
             P:zlib\nV:1.3.1-r2\nA:x86_64\np:so:libz.so.1=1.3.1\nD:so:libc.musl-x86_64.so.1\n\n\
             P:zlib-ng\nV:9-r0\nA:x86_64\np:so:libz.so.1=1.2.0\n\n\
             P:tool-old\nV:1-r0\nA:x86_64\np:cmd:tool=1-r0\nk:5\n\n\
             P:tool-new\nV:1-r0\nA:x86_64\np:cmd:tool=1-r0\nk:10\n\n\
             P:postfix\nV:3-r0\nA:x86_64\np:mta\n\n\
             P:helper\nV:1-r0\nA:x86_64\n\n\
             P:helper-openrc\nV:1-r0\nA:noarch\ni:openrc helper=1-r0\n\n",
        );
        let all = from_alpine(0, &own).chain(from_alpine(1, &main));
        let c = closure(Style::Apk, "app", "1.0-r0", all);
        let names: Vec<&str> = c.packages.iter().map(|f| f.name).collect();
        assert_eq!(
            names,
            ["zlib", "tool-new", "app-openrc", "helper", "helper-openrc"]
        );
        // Several could be the mail server: that is for a person to choose.
        assert_eq!(c.missing, ["mta", "gone ~ 2"]);
        assert_eq!(c.packages[0].file, "zlib-1.3.1-r2.apk");
        assert_eq!(c.packages[0].repo, 1);
        assert_eq!(
            c.packages[0].needed_by["app"].asks,
            ["so:libz.so.1", "zlib>=1.3"]
        );
        assert!(c.packages[1].only_with.is_empty());
        assert_eq!(c.packages[2].only_with, ["openrc"]);
        assert_eq!(c.packages[2].needed_by["app"].asks, ["app-openrc=1.0-r0"]);
        assert_eq!(c.packages[3].needed_by["app-openrc"].asks, ["helper"]);
    }
}
