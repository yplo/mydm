// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Ordering of upstream version strings: NuGet/SemVer (`1.2.3-beta.1+build`), Chocolatey
//! four-part dates (`2024.11.29`), winget free-form versions (`23.01`, `1.0.0.0`, `v2.1`).
//!
//! Rules: an optional leading `v` is ignored; build metadata after `+` is ignored; the part
//! before the first `-` is the release, split on `.` and `_` into segments compared one by one
//! (numbers numerically, otherwise text case-insensitively, a number before text); missing
//! segments count as 0 (`1.2` == `1.2.0`); a version with a pre-release tag sorts before the
//! same release without one, and tags compare like SemVer identifiers. A FreeBSD port epoch
//! (`,1` at the end) counts before everything else. A version that is a date (`2026-12-15`, as
//! Sysinternals has in winget) is a release: its hyphens start no pre-release tag.

use std::cmp::Ordering;

fn split(v: &str) -> (&str, Option<&str>) {
    let v = v.trim();
    let v = v
        .strip_prefix(['v', 'V'])
        .filter(|r| r.starts_with(|c: char| c.is_ascii_digit()))
        .unwrap_or(v);
    let v = v.split('+').next().unwrap_or(v);
    if is_date(v) {
        return (v, None);
    }
    match v.split_once('-') {
        Some((r, p)) => (r, Some(p)),
        None => (v, None),
    }
}

/// Year, month and day with hyphens between them, and nothing else.
fn is_date(v: &str) -> bool {
    let parts: Vec<&str> = v.split('-').collect();
    let number = |i: usize, digits: std::ops::RangeInclusive<usize>, max: u32| {
        digits.contains(&parts[i].len())
            && parts[i].bytes().all(|b| b.is_ascii_digit())
            && parts[i].parse().is_ok_and(|n: u32| (1..=max).contains(&n))
    };
    parts.len() == 3 && number(0, 4..=4, 9999) && number(1, 1..=2, 12) && number(2, 1..=2, 31)
}

fn seg_cmp(a: &str, b: &str) -> Ordering {
    match (a.parse::<u128>(), b.parse::<u128>()) {
        (Ok(x), Ok(y)) => x.cmp(&y),
        (Ok(_), Err(_)) => Ordering::Less,
        (Err(_), Ok(_)) => Ordering::Greater,
        _ => a.to_ascii_lowercase().cmp(&b.to_ascii_lowercase()),
    }
}

fn segments(s: &str) -> Vec<&str> {
    s.split(['.', '_', '-']).filter(|x| !x.is_empty()).collect()
}

fn release_cmp(a: &str, b: &str) -> Ordering {
    let (x, y) = (segments(a), segments(b));
    for i in 0..x.len().max(y.len()) {
        let o = seg_cmp(
            x.get(i).copied().unwrap_or("0"),
            y.get(i).copied().unwrap_or("0"),
        );
        if o != Ordering::Equal {
            return o;
        }
    }
    Ordering::Equal
}

/// A FreeBSD port epoch: `3.4.1_1,2` is (2, `3.4.1_1`). Only one comma and a short number, so a
/// Windows file version written `1, 2, 3, 4` isn't taken for one.
fn epoch(v: &str) -> (u32, &str) {
    match v.trim().split_once(',') {
        Some((r, e)) if (1..=3).contains(&e.len()) && e.bytes().all(|b| b.is_ascii_digit()) => {
            (e.parse().unwrap_or(0), r)
        }
        _ => (0, v),
    }
}

/// Compare two version strings.
pub fn compare(a: &str, b: &str) -> Ordering {
    let ((ea, a), (eb, b)) = (epoch(a), epoch(b));
    if ea != eb {
        return ea.cmp(&eb);
    }
    let (ra, pa) = split(a);
    let (rb, pb) = split(b);
    match release_cmp(ra, rb) {
        Ordering::Equal => {}
        o => return o,
    }
    match (pa, pb) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Greater,
        (Some(_), None) => Ordering::Less,
        (Some(x), Some(y)) => {
            let (x, y): (Vec<&str>, Vec<&str>) = (x.split('.').collect(), y.split('.').collect());
            for i in 0..x.len().max(y.len()) {
                match (x.get(i), y.get(i)) {
                    (None, Some(_)) => return Ordering::Less,
                    (Some(_), None) => return Ordering::Greater,
                    (Some(p), Some(q)) => match seg_cmp(p, q) {
                        Ordering::Equal => {}
                        o => return o,
                    },
                    (None, None) => break,
                }
            }
            Ordering::Equal
        }
    }
}

/// Whether the string carries a pre-release tag (`1.0-beta`).
pub fn is_prerelease(v: &str) -> bool {
    split(v).1.is_some()
}

#[cfg(test)]
mod tests {
    use super::*;
    use Ordering::*;

    #[test]
    fn orders_versions() {
        for (a, b, o) in [
            ("1.2.3", "1.2.10", Less),
            ("1.2", "1.2.0", Equal),
            ("1.2.0.1", "1.2", Greater),
            ("v2.1", "2.1", Equal),
            ("1.0.0-beta", "1.0.0", Less),
            ("1.0.0-alpha", "1.0.0-beta", Less),
            ("1.0.0-beta.2", "1.0.0-beta.11", Less),
            ("1.0.0-beta", "1.0.0-beta.1", Less),
            ("1.0.0+build5", "1.0.0", Equal),
            ("24.09", "24.08", Greater),
            ("2024.11.29", "2024.2.1", Greater),
            ("8.6.9", "8.6.10", Less),
            ("1.10a", "1.10", Greater),
            ("2026-12-15", "2026-7-1", Greater),
            ("2026-12-15", "2026.12.15", Equal),
            // FreeBSD ports: revision and epoch.
            ("3.4.1_1", "3.4.1", Greater),
            ("1.0,1", "2.5_3", Greater),
            ("1.0_2,1", "1.0_10,1", Less),
        ] {
            assert_eq!(compare(a, b), o, "{a} vs {b}");
            assert_eq!(compare(b, a), o.reverse(), "{b} vs {a}");
        }
        assert!(is_prerelease("1.0-rc1"));
        assert!(!is_prerelease("1.0"));
        // A date isn't a pre-release: the app would wait for its first version for ever.
        assert!(!is_prerelease("2026-12-15"));
        assert!(is_prerelease("2026-13-15"));
        assert!(is_prerelease("2026-12-15-beta"));
    }
}
