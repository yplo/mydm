// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Linux packages and the set an app brings along (`mdm.package_set`,
//! docs/design/app-dependencies.md "Linux packages"): version order as dpkg, rpm and apk have it,
//! the distribution release a set is for, and which members a device lacks.

use crate::apk_pkg;
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

/// Members of one set.
pub const MAX_MEMBERS: usize = 300;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Style {
    Deb,
    Rpm,
    /// Alpine; its rules are in [`apk_pkg`].
    Apk,
}

impl Style {
    pub fn of(format: &str) -> Option<Style> {
        match format {
            "deb" => Some(Style::Deb),
            "rpm" => Some(Style::Rpm),
            "apk" => Some(Style::Apk),
            _ => None,
        }
    }
}

/// What one package asks of another.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Need {
    /// The oldest installed version that will do; absent: any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at_least: Option<String>,
    /// What else would do: names of packages, or of what packages provide.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub or: Vec<String>,
    /// Alpine: everything it asks this package for, as the index writes it (`so:libz.so.1`,
    /// `zlib>=1.3`). The device needs the package unless what it has meets all of it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub asks: Vec<String>,
}

/// One package the app's installation may need.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Member {
    pub name: String,
    pub version: String,
    /// The packages that need it: the app, or others of the set. Empty: needed wherever it is
    /// not installed.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub needed_by: BTreeMap<String, Need>,
    /// Alpine: only on devices that have all of these (`openrc`, for a service's start script).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub only_with: Vec<String>,
    pub sha256: String,
    #[serde(default)]
    pub size: u64,
}

/// Everything an app needs besides itself, from the same distribution release.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageSet {
    /// `noble`, `bookworm`, `el9`, `f45`, `alpine3.23`: devices with another release leave the
    /// set alone.
    pub release: String,
    /// The processor it is for, as the distribution names it. Given for Alpine, where an app for
    /// every processor (`noarch`) still needs packages for one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub architecture: Option<String>,
    pub packages: Vec<Member>,
}

fn epoch(v: &str) -> (u64, &str) {
    match v.split_once(':') {
        Some((e, rest)) if !e.is_empty() && e.bytes().all(|b| b.is_ascii_digit()) => {
            (e.parse().unwrap_or(u64::MAX), rest)
        }
        _ => (0, v),
    }
}

/// Compares the runs of digits at the front as numbers of any length; what is left of both.
fn digits<'a>(a: &'a str, b: &'a str) -> (Ordering, &'a str, &'a str) {
    let cut = |s: &'a str| {
        let n = s.bytes().take_while(u8::is_ascii_digit).count();
        (s[..n].trim_start_matches('0'), &s[n..])
    };
    let ((x, a), (y, b)) = (cut(a), cut(b));
    (x.len().cmp(&y.len()).then_with(|| x.cmp(y)), a, b)
}

/// dpkg's `verrevcmp`: letters before other characters, `~` before everything, also the end.
fn deb_part<'a>(mut a: &'a str, mut b: &'a str) -> Ordering {
    let weight = |c: Option<char>| match c {
        Some('~') => -1,
        None => 0,
        Some(c) if c.is_ascii_digit() => 0,
        Some(c) if c.is_ascii_alphabetic() => c as i64,
        Some(c) => c as i64 + 256,
    };
    while !a.is_empty() || !b.is_empty() {
        loop {
            let (x, y) = (a.chars().next(), b.chars().next());
            let text = |c: Option<char>| c.is_some_and(|c| !c.is_ascii_digit());
            if !text(x) && !text(y) {
                break;
            }
            match weight(x).cmp(&weight(y)) {
                Ordering::Equal => {}
                o => return o,
            }
            a = &a[x.map_or(0, char::len_utf8)..];
            b = &b[y.map_or(0, char::len_utf8)..];
        }
        let (o, ra, rb) = digits(a, b);
        if o != Ordering::Equal {
            return o;
        }
        (a, b) = (ra, rb);
    }
    Ordering::Equal
}

/// rpm's `rpmvercmp`.
fn rpm_part<'a>(mut a: &'a str, mut b: &'a str) -> Ordering {
    fn separators(s: &str) -> &str {
        s.trim_start_matches(|c: char| !c.is_ascii_alphanumeric() && c != '~' && c != '^')
    }
    loop {
        (a, b) = (separators(a), separators(b));
        match (a.strip_prefix('~'), b.strip_prefix('~')) {
            (Some(x), Some(y)) => {
                (a, b) = (x, y);
                continue;
            }
            (Some(_), None) => return Ordering::Less,
            (None, Some(_)) => return Ordering::Greater,
            _ => {}
        }
        match (a.strip_prefix('^'), b.strip_prefix('^')) {
            (Some(x), Some(y)) => {
                (a, b) = (x, y);
                continue;
            }
            (Some(_), None) if b.is_empty() => return Ordering::Greater,
            (None, Some(_)) if a.is_empty() => return Ordering::Less,
            (Some(_), None) => return Ordering::Less,
            (None, Some(_)) => return Ordering::Greater,
            _ => {}
        }
        if a.is_empty() || b.is_empty() {
            return a.len().cmp(&b.len());
        }
        let number = |s: &str| s.starts_with(|c: char| c.is_ascii_digit());
        match (number(a), number(b)) {
            (true, true) => {
                let (o, ra, rb) = digits(a, b);
                if o != Ordering::Equal {
                    return o;
                }
                (a, b) = (ra, rb);
            }
            (true, false) => return Ordering::Greater,
            (false, true) => return Ordering::Less,
            (false, false) => {
                let n = |s: &str| s.bytes().take_while(u8::is_ascii_alphabetic).count();
                let ((x, ra), (y, rb)) = (a.split_at(n(a)), b.split_at(n(b)));
                match x.cmp(y) {
                    Ordering::Equal => (a, b) = (ra, rb),
                    o => return o,
                }
            }
        }
    }
}

/// Compare two full versions (`[epoch:]version[-release]`). For rpm a side without a release
/// matches every release, as in a requirement `foo >= 1.2`.
pub fn compare(style: Style, a: &str, b: &str) -> Ordering {
    if style == Style::Apk {
        return apk_pkg::compare(a, b);
    }
    let ((ea, a), (eb, b)) = (epoch(a), epoch(b));
    let (va, ra) = a.rsplit_once('-').map_or((a, None), |(v, r)| (v, Some(r)));
    let (vb, rb) = b.rsplit_once('-').map_or((b, None), |(v, r)| (v, Some(r)));
    let part = match style {
        Style::Rpm => rpm_part,
        _ => deb_part,
    };
    ea.cmp(&eb)
        .then_with(|| part(va, vb))
        .then_with(|| match (style, ra, rb) {
            (Style::Rpm, Some(x), Some(y)) => part(x, y),
            (Style::Rpm, _, _) => Ordering::Equal,
            _ => part(ra.unwrap_or(""), rb.unwrap_or("")),
        })
}

/// The releases a device may take a set for, from `/etc/os-release`. Derivatives name the
/// release they are built on (`UBUNTU_CODENAME`).
pub fn releases(os_release: &str) -> Vec<String> {
    let mut f = BTreeMap::new();
    for l in os_release.lines() {
        if let Some((k, v)) = l.split_once('=') {
            f.insert(k.trim(), v.trim().trim_matches(['"', '\'']).to_lowercase());
        }
    }
    // Alpine names no codename. Only Alpine itself: its derivatives have packages of their own.
    let alpine = (f.get("ID").map(String::as_str) == Some("alpine"))
        .then(|| apk_pkg::release_of(f.get("VERSION_ID")?))
        .flatten();
    // `platform:el9`, `platform:f45`.
    let platform = f
        .get("PLATFORM_ID")
        .and_then(|p| p.strip_prefix("platform:"));
    ["VERSION_CODENAME", "UBUNTU_CODENAME"]
        .iter()
        .filter_map(|k| f.get(k).map(String::as_str))
        .chain(platform)
        .filter(|r| !r.is_empty())
        .map(str::to_string)
        .chain(alpine)
        .collect()
}

/// The release of a distribution by its os-release `ID` and `VERSION_ID`, for agents that don't
/// report [`releases`].
pub fn release_of(id: &str, version: &str) -> Option<String> {
    if id == "alpine" {
        return apk_pkg::release_of(version);
    }
    let major = version.split('.').next().unwrap_or_default();
    let name = match (id, version, major) {
        ("ubuntu", "22.04", _) => "jammy",
        ("ubuntu", "24.04", _) => "noble",
        ("ubuntu", "26.04", _) => "resolute",
        ("debian", _, "11") => "bullseye",
        ("debian", _, "12") => "bookworm",
        ("debian", _, "13") => "trixie",
        _ if major.is_empty() || !major.bytes().all(|b| b.is_ascii_digit()) => return None,
        ("rhel" | "rocky" | "almalinux" | "centos" | "ol", ..) => {
            return Some(format!("el{major}"))
        }
        ("fedora", ..) => return Some(format!("f{major}")),
        _ => return None,
    };
    Some(name.to_string())
}

/// `el9` and `f45` are dnf releases, `alpine3.23` and `alpine-edge` apk ones, names such as
/// `noble` apt ones.
pub fn style_of_release(release: &str) -> Style {
    if release.starts_with("alpine") {
        Style::Apk
    } else if release.ends_with(|c: char| c.is_ascii_digit()) {
        Style::Rpm
    } else {
        Style::Deb
    }
}

/// The members a device lacks for `app`: those something being installed needs, where the device
/// has neither the package in a version that will do nor another that does the same job
/// (`provided`; for Alpine: whether something installed meets a dependency). What only installed
/// packages need is left alone, as the package manager would.
pub fn lacking<'a>(
    style: Style,
    app: &str,
    set: &'a PackageSet,
    installed: &BTreeMap<String, String>,
    mut provided: impl FnMut(&str) -> bool,
) -> Vec<&'a Member> {
    let mut unmet = |m: &Member, n: &Need| match installed.get(&m.name) {
        _ if !m.only_with.iter().all(|o| provided(o)) => false,
        _ if !n.asks.is_empty() => !n.asks.iter().all(|a| provided(a)),
        Some(have) => n
            .at_least
            .as_ref()
            .is_some_and(|min| compare(style, have, min).is_lt()),
        None => !n.or.iter().any(|o| provided(o)),
    };
    let mut open: Vec<&Member> = set.packages.iter().take(MAX_MEMBERS).collect();
    let mut taken: BTreeSet<&str> = BTreeSet::from([app]);
    loop {
        let (now, rest): (Vec<_>, Vec<_>) = open.into_iter().partition(|m| {
            if m.needed_by.is_empty() {
                return unmet(m, &Need::default());
            }
            let mut by = m.needed_by.iter();
            by.any(|(by, n)| taken.contains(by.as_str()) && unmet(m, n))
        });
        open = rest;
        if now.is_empty() {
            break;
        }
        taken.extend(now.iter().map(|m| m.name.as_str()));
    }
    set.packages
        .iter()
        .take(MAX_MEMBERS)
        .filter(|m| taken.contains(m.name.as_str()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_as_the_package_managers_order_them() {
        for (a, b) in [
            ("1.2-3", "1.2-10"),
            ("1.0~rc1-1", "1.0-1"),
            ("9.9", "1:0.1"),
            ("2.39-0ubuntu8", "2.39-0ubuntu8.3"),
            ("1.0", "1.0a"),
            ("1.0a", "1.0+b"),
        ] {
            assert_eq!(compare(Style::Deb, a, b), Ordering::Less, "{a} < {b}");
            assert_eq!(compare(Style::Deb, b, a), Ordering::Greater, "{b} > {a}");
        }
        for (a, b) in [
            ("1.2-3.el9", "1.2-10.el9"),
            ("1.0~rc1-1", "1.0-1"),
            ("1.0-1", "1.0^git1-1"),
            ("1.0^git1-1", "1.0.1-1"),
            ("2.0a", "2.0.1"),
            ("1.05", "1.6"),
        ] {
            assert_eq!(compare(Style::Rpm, a, b), Ordering::Less, "{a} < {b}");
            assert_eq!(compare(Style::Rpm, b, a), Ordering::Greater, "{b} > {a}");
        }
        assert_eq!(compare(Style::Rpm, "1.2-3.el9", "1.2"), Ordering::Equal);
        assert_eq!(compare(Style::Deb, "0:1.02-1", "1.2-1"), Ordering::Equal);
    }

    #[test]
    fn releases_of_a_device() {
        let mint = "ID=linuxmint\nVERSION_CODENAME=wilma\nUBUNTU_CODENAME=noble\n";
        assert_eq!(releases(mint), ["wilma", "noble"]);
        let rocky = "ID=\"rocky\"\nVERSION_ID=\"9.6\"\nPLATFORM_ID=\"platform:el9\"\n";
        assert_eq!(releases(rocky), ["el9"]);
        assert_eq!(release_of("almalinux", "9.6").as_deref(), Some("el9"));
        assert_eq!(release_of("ubuntu", "24.04").as_deref(), Some("noble"));
        assert_eq!(release_of("arch", "rolling"), None);
        let alpine = "NAME=\"Alpine Linux\"\nID=alpine\nVERSION_ID=3.23.2\n";
        assert_eq!(releases(alpine), ["alpine3.23"]);
        assert!(releases("ID=postmarketos\nID_LIKE=alpine\nVERSION_ID=25.12\n").is_empty());
        assert_eq!(
            release_of("alpine", "3.22.0").as_deref(),
            Some("alpine3.22")
        );
        assert_eq!(style_of_release("alpine3.23"), Style::Apk);
        assert_eq!(style_of_release("alpine-edge"), Style::Apk);
        assert_eq!(style_of_release("f45"), Style::Rpm);
        assert_eq!(style_of_release("trixie"), Style::Deb);
    }

    #[test]
    fn only_what_is_missing_or_too_old() {
        let m = |name: &str, at_least: Option<&str>| Member {
            name: name.into(),
            version: "2.0-1".into(),
            needed_by: BTreeMap::from([(
                "app".to_string(),
                Need {
                    at_least: at_least.map(Into::into),
                    ..Default::default()
                },
            )]),
            ..Default::default()
        };
        let set = PackageSet {
            release: "noble".into(),
            packages: vec![
                m("new", None),
                m("old", Some("1.5")),
                m("fine", Some("1.5")),
            ],
            ..Default::default()
        };
        let have = [("old", "1.4-9"), ("fine", "1.5-1")]
            .map(|(n, v)| (n.to_string(), v.to_string()))
            .into();
        let names: Vec<&str> = lacking(Style::Deb, "app", &set, &have, |_| false)
            .iter()
            .map(|m| m.name.as_str())
            .collect();
        assert_eq!(names, ["new", "old"]);
    }

    /// Rocky 9 (lab, 13 Dec 2026): the set also holds what an empty system would need.
    #[test]
    fn only_what_something_being_installed_needs() {
        // Each need: who, what else would do, the oldest version.
        type By<'a> = (&'a str, &'a [&'a str], Option<&'a str>);
        let m = |name: &str, needed_by: &[By]| Member {
            name: name.into(),
            needed_by: needed_by
                .iter()
                .map(|(n, or, min)| {
                    let need = Need {
                        at_least: min.map(Into::into),
                        or: or.iter().map(|o| o.to_string()).collect(),
                        ..Default::default()
                    };
                    (n.to_string(), need)
                })
                .collect(),
            ..Default::default()
        };
        let set = PackageSet {
            release: "el9".into(),
            packages: vec![
                m("langpack-aa", &[("glibc", &["glibc-langpack"], None)]),
                m(
                    "glibc",
                    &[("glibc-common", &[], Some("2-1")), ("slang", &[], None)],
                ),
                m("glibc-common", &[("glibc", &[], Some("2-1"))]),
                m("terminfo", &[("slang", &[], None)]),
                m("slang", &[("app", &[], None)]),
                m("exim", &[("app", &["mta"], None)]),
            ],
            ..Default::default()
        };
        let names = |have: &[&str], provided: &[&str]| -> Vec<String> {
            let have = have.iter().map(|n| (n.to_string(), "1-1".into())).collect();
            lacking(Style::Rpm, "app", &set, &have, |c| provided.contains(&c))
                .iter()
                .map(|m| m.name.clone())
                .collect()
        };
        // glibc is there, so what it needs is too, and only its own parts ask for the newest; a
        // mail server is there under another name.
        let libc = ["glibc", "glibc-common"];
        assert_eq!(names(&libc, &["mta"]), ["terminfo", "slang"]);
        assert_eq!(names(&["glibc", "glibc-common", "slang"], &[]), ["exim"]);
        assert_eq!(names(&[], &[]).len(), 6);
    }

    #[test]
    fn alpine_packages_that_no_longer_provide_what_is_asked() {
        let m = |name: &str, by: &str, asks: &[&str]| Member {
            name: name.into(),
            version: "2.0-r0".into(),
            needed_by: BTreeMap::from([(
                by.to_string(),
                Need {
                    asks: asks.iter().map(|a| a.to_string()).collect(),
                    ..Default::default()
                },
            )]),
            ..Default::default()
        };
        let mut openrc = m("app-openrc", "app", &["app-openrc=2.0-r0"]);
        openrc.only_with = vec!["openrc".into()];
        let set = PackageSet {
            release: "alpine3.23".into(),
            packages: vec![
                m("libold", "app", &["so:libold.so.2"]),
                m("libfine", "app", &["so:libfine.so.1", "libfine>=1.5"]),
                m("libdeep", "libfine", &["so:libdeep.so.1"]),
                openrc,
            ],
            ..Default::default()
        };
        let names = |db: &str| -> Vec<String> {
            let have = apk_pkg::Installed::parse(db);
            lacking(Style::Apk, "app", &set, &have.packages, |d| have.meets(d))
                .iter()
                .map(|m| m.name.clone())
                .collect()
        };
        let db = "P:libold\nV:1.0-r0\np:so:libold.so.1=1.0\n\nP:libfine\nV:1.5-r2\np:so:libfine.so.1=1.5\n";
        // Installed but without the library asked for; what libfine needs is there with it.
        assert_eq!(names(db), ["libold"]);
        let served = format!("{db}\nP:openrc\nV:0.60-r0\n");
        assert_eq!(names(&served), ["libold", "app-openrc"]);
        assert_eq!(names(""), ["libold", "libfine", "libdeep"]);
    }
}
