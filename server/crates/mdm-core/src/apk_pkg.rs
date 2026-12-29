// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Alpine packages as apk-tools reads them (docs/design/app-dependencies.md "Alpine"): the order
//! of versions, one dependency (`so:libz.so.1`, `name>=1.2`, `name~1.2`), and the list of what is
//! installed (`/lib/apk/db/installed`). Shared by staging, which works a package set out, and the
//! agent, which decides what of it is lacking.

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap};

/// The parts of a version in the order apk-tools ranks them: where two versions part ways, the
/// one that goes on with a later kind is the older one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Part<'a> {
    First(&'a str),
    Number(&'a str),
    Letter(u8),
    Suffix(u8),
    SuffixNumber(&'a str),
    Commit(&'a str),
    Revision(&'a str),
    End,
    Invalid,
}

/// `_alpha` … `_rc` come before the version itself, `_cvs` … `_p` after it.
const SUFFIXES: [&str; 9] = ["alpha", "beta", "pre", "rc", "cvs", "svn", "git", "hg", "p"];
const BEFORE: u8 = 4;

impl Part<'_> {
    fn kind(&self) -> u8 {
        match self {
            Part::First(_) => 0,
            Part::Number(_) => 1,
            Part::Letter(_) => 2,
            Part::Suffix(_) => 3,
            Part::SuffixNumber(_) => 4,
            Part::Commit(_) => 5,
            Part::Revision(_) => 6,
            Part::End => 7,
            Part::Invalid => 8,
        }
    }
}

/// Reads a version part by part.
struct Parts<'a> {
    rest: &'a str,
    /// The kind read last; `None` before the first.
    last: Option<u8>,
}

fn run(s: &str, of: impl Fn(u8) -> bool) -> (&str, &str) {
    s.split_at(s.bytes().take_while(|b| of(*b)).count())
}

impl<'a> Parts<'a> {
    fn new(v: &'a str) -> Self {
        Parts {
            rest: v,
            last: None,
        }
    }

    fn next(&mut self) -> Part<'a> {
        let p = self.read().unwrap_or(Part::Invalid);
        self.last = Some(p.kind());
        p
    }

    fn digits(&mut self, s: &'a str) -> Option<&'a str> {
        let (n, rest) = run(s, |b| b.is_ascii_digit());
        self.rest = rest;
        (!n.is_empty()).then_some(n)
    }

    fn read(&mut self) -> Option<Part<'a>> {
        let s = self.rest;
        let Some(last) = self.last else {
            return self.digits(s).map(Part::First);
        };
        let Some(c) = s.bytes().next() else {
            return Some(Part::End);
        };
        match c {
            b'.' if last <= 1 => self.digits(&s[1..]).map(Part::Number),
            b'a'..=b'z' if last <= 1 => {
                self.rest = &s[1..];
                Some(Part::Letter(c))
            }
            b'0'..=b'9' if last == 3 => self.digits(s).map(Part::SuffixNumber),
            b'_' if last <= 4 => {
                let (name, rest) = run(&s[1..], |b| b.is_ascii_lowercase());
                self.rest = rest;
                let n = SUFFIXES.iter().position(|x| *x == name)?;
                Some(Part::Suffix(n as u8))
            }
            b'~' if last <= 4 => {
                let (hash, rest) = run(&s[1..], |b| b.is_ascii_hexdigit());
                self.rest = rest;
                (!hash.is_empty()).then_some(Part::Commit(hash))
            }
            b'-' if last <= 5 => self.digits(s.strip_prefix("-r")?).map(Part::Revision),
            _ => None,
        }
    }
}

/// Whether apk-tools takes `v` for a version.
pub fn valid(v: &str) -> bool {
    let mut parts = Parts::new(v);
    loop {
        match parts.next() {
            Part::End => return true,
            Part::Invalid => return false,
            _ => {}
        }
    }
}

/// Numbers of any length.
fn numbers(a: &str, b: &str) -> Ordering {
    let (a, b) = (a.trim_start_matches('0'), b.trim_start_matches('0'));
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

fn order(a: &str, b: &str, fuzzy: bool) -> Ordering {
    let (mut pa, mut pb) = (Parts::new(a), Parts::new(b));
    loop {
        let (x, y) = (pa.next(), pb.next());
        let o = match (x, y) {
            (Part::End, Part::End) => return Ordering::Equal,
            // Nothing to order by; still the same answer each time.
            (Part::Invalid, Part::Invalid) => return a.cmp(b),
            // A number after a dot with a zero in front counts as a fraction: 1.05 before 1.6.
            (Part::Number(m), Part::Number(n)) if m.starts_with('0') || n.starts_with('0') => {
                m.cmp(n)
            }
            (Part::First(m), Part::First(n))
            | (Part::Number(m), Part::Number(n))
            | (Part::SuffixNumber(m), Part::SuffixNumber(n))
            | (Part::Revision(m), Part::Revision(n)) => numbers(m, n),
            (Part::Letter(m), Part::Letter(n)) | (Part::Suffix(m), Part::Suffix(n)) => m.cmp(&n),
            (Part::Commit(m), Part::Commit(n)) => m.cmp(n),
            (_, Part::End) if fuzzy => return Ordering::Equal,
            (Part::Suffix(s), _) if s < BEFORE => return Ordering::Less,
            (_, Part::Suffix(s)) if s < BEFORE => return Ordering::Greater,
            _ => return y.kind().cmp(&x.kind()),
        };
        if o != Ordering::Equal {
            return o;
        }
    }
}

/// Compare two versions: `1.2_rc1-r0` < `1.2-r0` < `1.2_p1-r0` < `1.2a-r0` < `1.2.1-r0`.
pub fn compare(a: &str, b: &str) -> Ordering {
    order(a, b, false)
}

/// One dependency, as an index's `D:` line, `/etc/apk/world` or a `p:` line names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Dep<'a> {
    /// `!name`: must not be there.
    pub conflict: bool,
    pub name: &'a str,
    /// The relation (`=`, `<`, `<=`, `>`, `>=`, `~`, `>~`…) and the version; `><` is a checksum.
    pub bound: Option<(&'a str, &'a str)>,
}

impl<'a> Dep<'a> {
    pub fn parse(s: &'a str) -> Option<Dep<'a>> {
        let (conflict, s) = match s.strip_prefix('!') {
            Some(rest) => (true, rest),
            None => (false, s),
        };
        // `name@tag` and `name=1.2@tag` name a repository of the device.
        let s = match s.char_indices().skip(1).find(|(_, c)| *c == '@') {
            Some((i, _)) => &s[..i],
            None => s,
        };
        let is_op = |c: char| "<>=~".contains(c);
        let (name, rest) = s.split_at(s.find(is_op).unwrap_or(s.len()));
        let bound = rest.split_at(rest.find(|c| !is_op(c)).unwrap_or(rest.len()));
        let bound = match bound {
            ("", _) => None,
            (_, "") => return None,
            b => Some(b),
        };
        (!name.is_empty()).then_some(Dep {
            conflict,
            name,
            bound,
        })
    }

    /// Whether something called (or providing) [`Dep::name`] in `version` meets it. What is
    /// provided without a version doesn't meet a need for one.
    pub fn takes(&self, version: Option<&str>) -> bool {
        match (self.bound, version) {
            (None, _) => true,
            (Some((op, want)), Some(v)) => takes(op, want, v),
            _ => false,
        }
    }
}

/// Whether version `v` stands in the relation `op` to `want`. `~1.2` is 1.2 and everything that
/// starts with it.
pub fn takes(op: &str, want: &str, v: &str) -> bool {
    let has = |c: char| op.contains(c);
    if has('<') && has('>') {
        return false;
    }
    match order(v, want, has('~')) {
        Ordering::Equal => has('=') || has('~'),
        Ordering::Less => has('<'),
        Ordering::Greater => has('>'),
    }
}

/// What is installed on an Alpine device.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Installed {
    /// Version by package name.
    pub packages: BTreeMap<String, String>,
    /// Names installed packages provide, each with its versions.
    provides: HashMap<String, Vec<Option<String>>>,
}

impl Installed {
    /// From `/lib/apk/db/installed`: the records of an `APKINDEX` with file lists.
    pub fn parse(db: &str) -> Installed {
        let mut out = Installed::default();
        let mut name = "";
        for line in db.lines() {
            match line.split_once(':') {
                Some(("P", v)) => name = v.trim(),
                Some(("V", v)) if !name.is_empty() => {
                    out.packages.insert(name.into(), v.trim().into());
                }
                Some(("p", v)) => {
                    for d in v.split_whitespace().filter_map(Dep::parse) {
                        let version = d.bound.map(|b| b.1.to_string());
                        out.provides.entry(d.name.into()).or_default().push(version);
                    }
                }
                _ => {}
            }
            if line.is_empty() {
                name = "";
            }
        }
        out
    }

    /// Whether something installed meets a dependency.
    pub fn meets(&self, dep: &str) -> bool {
        let Some(d) = Dep::parse(dep) else {
            return false;
        };
        let named = self.packages.get(d.name);
        let met = named.is_some_and(|v| d.takes(Some(v)))
            || self
                .provides
                .get(d.name)
                .is_some_and(|l| l.iter().any(|v| d.takes(v.as_deref())));
        met != d.conflict
    }
}

/// `alpine3.23` from a device's `VERSION_ID` (`3.23.2`); an edge device has a snapshot such as
/// `3.24.0_alpha20260127`.
pub fn release_of(version_id: &str) -> Option<String> {
    if version_id.contains("_alpha") || version_id == "edge" {
        return Some("alpine-edge".into());
    }
    let mut n = version_id.split('.');
    let number = |s: Option<&str>| {
        s.filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
            .map(str::to_string)
    };
    Some(format!("alpine{}.{}", number(n.next())?, number(n.next())?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_as_apk_orders_them() {
        // Each list from the oldest to the newest.
        for list in [
            &[
                "1.2_alpha-r0",
                "1.2_alpha2-r0",
                "1.2_beta1-r0",
                "1.2_pre1-r0",
                "1.2_rc1-r0",
                "1.2_rc10-r0",
                "1.2-r0",
                "1.2-r1",
                "1.2-r10",
                "1.2_cvs1-r0",
                "1.2_svn1-r0",
                "1.2_git20240101-r0",
                "1.2_hg1-r0",
                "1.2_p1-r0",
                "1.2_p2-r0",
                "1.2a-r0",
                "1.2b-r0",
                "1.2.0-r0",
                "1.2.1-r0",
                "1.10-r0",
                "2-r0",
                "10.0-r0",
            ][..],
            // A zero in front makes a number after a dot a fraction, but not the first one.
            &["1.05", "1.1", "1.6", "1.10"],
            &["1.0", "1.01", "1.1"],
            &["1.36.1-r3", "1.36.1-r29"],
            &["1.2_p1-r0", "1.2_p1_git1-r0"],
            // Longer than any integer type.
            &[
                "20240101000000000000000000000000000001-r0",
                "20240101000000000000000000000000000002-r0",
            ],
        ] {
            for (i, a) in list.iter().enumerate() {
                for b in &list[i + 1..] {
                    assert_eq!(compare(a, b), Ordering::Less, "{a} < {b}");
                    assert_eq!(compare(b, a), Ordering::Greater, "{b} > {a}");
                }
            }
        }
        for (a, b) in [("1.2-r0", "1.2-r0"), ("01.2", "1.2"), ("1.2-r01", "1.2-r1")] {
            assert_eq!(compare(a, b), Ordering::Equal, "{a} = {b}");
        }
        assert_eq!(compare("1.2-r0", "1.2"), Ordering::Greater);
        assert_eq!(compare("x", "y"), Ordering::Less);
    }

    #[test]
    fn what_a_version_is() {
        for v in ["1", "1.2.3", "1.2a_rc1_git2~0af3-r7", "2024b-r0", "0_git1"] {
            assert!(valid(v), "{v}");
        }
        for v in [
            "", "a1", "1..2", "1.2-1", "1.2-r", "1.2_foo", "1a.2", "1.2ab",
        ] {
            assert!(!valid(v), "{v}");
        }
    }

    #[test]
    fn dependencies() {
        let d = |s| Dep::parse(s).unwrap();
        assert_eq!(d("so:libc.musl-x86_64.so.1").bound, None);
        assert_eq!(d("name>=1.2").bound, Some((">=", "1.2")));
        assert_eq!(d("name@edge").name, "name");
        assert_eq!(d("name=1.2@edge").bound, Some(("=", "1.2")));
        assert!(d("!busybox<1.3").conflict);
        assert_eq!(d("so:libstdc++.so.6=6.0.33").name, "so:libstdc++.so.6");
        assert!(Dep::parse("name>=").is_none());
        assert!(Dep::parse("").is_none());
        for (dep, yes, no) in [
            ("a=1.2-r0", "1.2-r0", "1.2-r1"),
            ("a>=1.2", "1.3-r0", "1.1-r9"),
            ("a<2", "1.9-r0", "2.0-r0"),
            ("a>1.2-r0", "1.2-r1", "1.2-r0"),
            ("a~1.2", "1.2.7-r3", "1.20-r0"),
            ("a~=1.2", "1.2-r3", "1.3-r0"),
            ("a>~1.2", "1.3-r0", "1.1-r0"),
        ] {
            assert!(d(dep).takes(Some(yes)), "{dep} takes {yes}");
            assert!(!d(dep).takes(Some(no)), "{dep} refuses {no}");
        }
        assert!(!d("a>=1").takes(None));
        assert!(d("a").takes(None));
        assert!(!d("a><Q1abc=").takes(Some("1")));
    }

    #[test]
    fn what_is_installed() {
        let i = Installed::parse(
            "C:Q1x=\nP:zlib\nV:1.3.1-r2\nA:x86_64\np:so:libz.so.1=1.3.1 mta\nF:lib\nR:libz.so.1\n\nP:hello\nV:1.0-r0\n",
        );
        assert_eq!(i.packages["zlib"], "1.3.1-r2");
        assert_eq!(i.packages.len(), 2);
        for dep in [
            "zlib",
            "zlib>=1.3",
            "so:libz.so.1",
            "mta",
            "!gone",
            "hello~1.0",
        ] {
            assert!(i.meets(dep), "{dep}");
        }
        for dep in ["zlib>=1.4", "so:libz.so.2", "mta>=1", "!hello", "gone"] {
            assert!(!i.meets(dep), "{dep}");
        }
    }

    #[test]
    fn releases() {
        assert_eq!(release_of("3.23.2").as_deref(), Some("alpine3.23"));
        assert_eq!(
            release_of("3.24.0_alpha20260127").as_deref(),
            Some("alpine-edge")
        );
        assert_eq!(release_of("3"), None);
        assert_eq!(release_of("x.y"), None);
    }
}
