// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! What a package says it needs (docs/design/app-dependencies.md): the strings kept in
//! `Resolved::dependencies` (`id`, `id@range`) read as a package ID and a version range, and how
//! the needs of two versions differ. Ranges are NuGet's (`1.0` = this or later, `[1.0]`,
//! `[1.0,2.0)`) and winget's minimum (`>=1.0`).

use crate::version::compare;
use std::cmp::Ordering;

/// One end of a range: the version, and whether it is part of the range.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bound {
    pub version: String,
    pub inclusive: bool,
}

/// A package another one needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Need {
    pub id: String,
    /// The range as the feed wrote it.
    pub range: Option<String>,
    pub min: Option<Bound>,
    pub max: Option<Bound>,
}

impl Need {
    /// Read `id` or `id@range`. A range nobody can read counts as any version: the feed's typing
    /// error must not stop an app for good.
    pub fn parse(s: &str) -> Need {
        let (id, range) = match s.split_once('@') {
            Some((i, r)) => (i.trim(), Some(r.trim()).filter(|r| !r.is_empty())),
            None => (s.trim(), None),
        };
        let (min, max) = range.map(bounds).unwrap_or_default();
        Need {
            id: id.to_string(),
            range: range.map(str::to_string),
            min,
            max,
        }
    }

    /// Whether a version is in the range.
    pub fn fits(&self, version: &str) -> bool {
        let low = self
            .min
            .as_ref()
            .is_none_or(|b| match compare(version, &b.version) {
                Ordering::Greater => true,
                Ordering::Equal => b.inclusive,
                Ordering::Less => false,
            });
        let high = self
            .max
            .as_ref()
            .is_none_or(|b| match compare(version, &b.version) {
                Ordering::Less => true,
                Ordering::Equal => b.inclusive,
                Ordering::Greater => false,
            });
        low && high
    }

    /// No version can meet both: one range ends before the other begins.
    pub fn excludes(&self, other: &Need) -> bool {
        let before = |a: &Need, b: &Need| match (&a.max, &b.min) {
            (Some(max), Some(min)) => match compare(&max.version, &min.version) {
                Ordering::Less => true,
                Ordering::Equal => !(max.inclusive && min.inclusive),
                Ordering::Greater => false,
            },
            _ => false,
        };
        before(self, other) || before(other, self)
    }

    /// Only Chocolatey itself uses these (script helpers, its own program, Windows updates its
    /// scripts look for): MyDM never runs Chocolatey's scripts, so no device needs them.
    pub fn helper(&self) -> bool {
        let l = self.id.to_ascii_lowercase();
        let kb = l
            .strip_prefix("kb")
            .is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()));
        l.ends_with(".extension") || l.ends_with(".hook") || l == "chocolatey" || kb
    }
}

fn bounds(r: &str) -> (Option<Bound>, Option<Bound>) {
    let bound = |v: &str, inclusive| {
        let v = v.trim();
        (!v.is_empty()).then(|| Bound {
            version: v.to_string(),
            inclusive,
        })
    };
    if let Some(v) = r.strip_prefix(">=") {
        return (bound(v, true), None);
    }
    let (open, close) = (r.chars().next(), r.chars().last());
    if !matches!(open, Some('[' | '(')) {
        return (bound(r, true), None);
    }
    if !matches!(close, Some(']' | ')')) || r.len() < 2 {
        return (None, None);
    }
    let inner = &r[1..r.len() - 1];
    match inner.split_once(',') {
        Some((a, b)) => (bound(a, open == Some('[')), bound(b, close == Some(']'))),
        None => (bound(inner, true), bound(inner, true)),
    }
}

/// The needs of a version, each package once, without Chocolatey's helpers.
pub fn needs(dependencies: &[String]) -> Vec<Need> {
    let mut out: Vec<Need> = Vec::new();
    for d in dependencies {
        let n = Need::parse(d);
        if n.id.is_empty() || n.helper() || out.iter().any(|o| o.id.eq_ignore_ascii_case(&n.id)) {
            continue;
        }
        out.push(n);
    }
    out
}

/// How a need compares with the version before.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Change {
    Same,
    /// Not needed before.
    Added,
    /// Needed before, but an older version would do.
    Raised,
}

/// `before` = the needs of the version before.
pub fn change(need: &Need, before: &[Need]) -> Change {
    let Some(old) = before.iter().find(|b| b.id.eq_ignore_ascii_case(&need.id)) else {
        return Change::Added;
    };
    match (&old.min, &need.min) {
        (None, Some(_)) => Change::Raised,
        (Some(a), Some(b)) if compare(&b.version, &a.version).is_gt() => Change::Raised,
        _ => Change::Same,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges() {
        for (dep, fits, not) in [
            ("a", vec!["0", "9"], vec![]),
            ("a@1.3.3", vec!["1.3.3", "2"], vec!["1.3.2"]),
            ("a@>=14.0", vec!["14.0.0", "14.44.1"], vec!["13.9"]),
            ("a@[1.0]", vec!["1.0.0"], vec!["1.0.1", "0.9"]),
            ("a@[1.0,2.0)", vec!["1.0", "1.9"], vec!["2.0", "0.9"]),
            ("a@(1.0,2.0]", vec!["1.1", "2.0"], vec!["1.0", "2.1"]),
            ("a@(,2.0]", vec!["0.1", "2.0"], vec!["2.1"]),
            ("a@[1.0,", vec!["0", "5"], vec![]),
            ("a@[", vec!["5"], vec![]),
        ] {
            let n = Need::parse(dep);
            assert_eq!(n.id, "a");
            for v in fits {
                assert!(n.fits(v), "{dep} {v}");
            }
            for v in not {
                assert!(!n.fits(v), "{dep} {v}");
            }
        }
    }

    #[test]
    fn ranges_that_exclude_each_other() {
        for (a, b, want) in [
            ("a@[5.0,6.0)", "a@6.0", true),
            ("a@[5.0,6.0]", "a@6.0", false),
            ("a@[1.0]", "a@[1.1]", true),
            ("a@[5.0,6.0)", "a@5.2", false),
            ("a", "a@[1.0]", false),
        ] {
            let (a, b) = (Need::parse(a), Need::parse(b));
            assert_eq!(a.excludes(&b), want, "{a:?} {b:?}");
            assert_eq!(b.excludes(&a), want, "{b:?} {a:?}");
        }
    }

    #[test]
    fn needs_leave_helpers_out() {
        let n = needs(&[
            "chocolatey-core.extension@1.3.3".into(),
            "KB2919355@1.0".into(),
            "chocolatey@0.10".into(),
            "vcredist140@14.20".into(),
            "VCRedist140".into(),
            "kbdtool".into(),
        ]);
        let ids: Vec<&str> = n.iter().map(|n| n.id.as_str()).collect();
        assert_eq!(ids, ["vcredist140", "kbdtool"]);
    }

    #[test]
    fn changes() {
        let before = needs(&["a@1.0".into(), "b".into(), "c@2.0".into()]);
        let c = |s: &str| change(&Need::parse(s), &before);
        assert_eq!(c("A@1.0"), Change::Same);
        assert_eq!(c("a@1.1"), Change::Raised);
        assert_eq!(c("b@1.0"), Change::Raised);
        assert_eq!(c("c"), Change::Same);
        assert_eq!(c("d"), Change::Added);
    }
}
