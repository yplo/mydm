// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Short maker and model names for device naming (docs/design/device-naming-rules.md, "Short makers
//! and models"): `ASUSTeK COMPUTER INC.` is `ASUS`, `ROG Flow Z13 GZ302EA_GZ302EA` is `Z13`.

/// How a maker's name begins in what firmware reports (lower case), and what people call it. Only
/// makers whose reported name doesn't begin with that already.
const MAKERS: &[(&str, &str)] = &[
    ("asustek", "ASUS"),
    ("hewlett packard enterprise", "HPE"),
    ("hewlett-packard", "HP"),
    // MINISFORUM's PCs report the name of its parent company.
    ("micro computer (hk)", "Minisforum"),
    ("micro computer(hk)", "Minisforum"),
    ("micro-star", "MSI"),
    ("innotek gmbh", "VirtualBox"),
];

/// Words that say what kind of company it is, not which.
const COMPANY: &[&str] = &[
    "ag",
    "co",
    "company",
    "computer",
    "computers",
    "corp",
    "corporation",
    "electronics",
    "gmbh",
    "inc",
    "incorporated",
    "international",
    "limited",
    "llc",
    "ltd",
    "technologies",
    "technology",
    "the",
];

/// What firmware says when the maker of a board filled in nothing (lower case).
const EMPTY: &[&str] = &[
    "default string",
    "not applicable",
    "not specified",
    "o.e.m.",
    "oem",
    "system manufacturer",
    "system product name",
    "to be filled by o.e.m.",
    "unknown",
];

fn known(s: &str) -> Option<&str> {
    let s = s.trim();
    (!s.is_empty() && !EMPTY.contains(&s.to_lowercase().as_str())).then_some(s)
}

/// Words without the signs around them; what stands in brackets is left out.
fn words(s: &str) -> Vec<&str> {
    let mut depth = 0;
    s.split_inclusive(['(', ')', ' ', '_', '/', '\t'])
        .filter_map(|w| {
            let inside = depth > 0;
            if w.ends_with('(') {
                depth += 1;
            } else if w.ends_with(')') && depth > 0 {
                depth -= 1;
            }
            let w = w.trim_matches(|c: char| !c.is_alphanumeric());
            (!inside && !w.is_empty()).then_some(w)
        })
        .collect()
}

/// The maker as people know it; `None` where the firmware names none.
pub fn maker(reported: &str) -> Option<String> {
    let s = known(reported)?;
    let lower = s.to_lowercase();
    if let Some((_, short)) = MAKERS.iter().find(|(m, _)| lower.starts_with(m)) {
        return Some((*short).into());
    }
    let words = words(s);
    let own = words
        .iter()
        .find(|w| !COMPANY.contains(&w.to_lowercase().as_str()));
    own.or(words.first()).map(|w| w.to_string())
}

/// The part of a model that tells it from the maker's others: its first word of at least three
/// letters and digits with a digit in it (`Z13`, `7440`), else everything up to its first number
/// (`Pixel 9`), else the whole model without `series`.
pub fn model(reported: &str, manufacturer: Option<&str>) -> Option<String> {
    let s = known(reported)?;
    let mut words = words(s);
    let maker = manufacturer.and_then(maker).unwrap_or_default();
    if words.len() > 1 && words[0].eq_ignore_ascii_case(&maker) {
        words.remove(0);
    }
    let digit = |w: &str| w.chars().any(|c| c.is_ascii_digit());
    let number = |w: &str| {
        digit(w) && w.chars().filter(char::is_ascii_alphanumeric).count() >= 3 && !ordinal(w)
    };
    if let Some(w) = words.iter().find(|w| number(w)) {
        return Some(w.to_string());
    }
    let end = words.iter().position(|w| digit(w)).map(|i| i + 1);
    let kept: Vec<&str> = words[..end.unwrap_or(words.len())]
        .iter()
        .copied()
        .filter(|w| !w.eq_ignore_ascii_case("series"))
        .collect();
    if kept.is_empty() {
        return Some(s.to_string());
    }
    Some(kept.join(" "))
}

/// `11th`, as in `Surface Pro 11th Edition`.
fn ordinal(w: &str) -> bool {
    let rest = w.trim_start_matches(|c: char| c.is_ascii_digit());
    rest.len() < w.len() && ["st", "nd", "rd", "th"].contains(&rest.to_lowercase().as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn makers() {
        for (reported, want) in [
            ("ASUSTeK COMPUTER INC.", "ASUS"),
            ("Micro Computer (HK) Tech Limited", "Minisforum"),
            ("Dell Inc.", "Dell"),
            ("LENOVO", "LENOVO"),
            ("HP", "HP"),
            ("Hewlett-Packard", "HP"),
            ("Hewlett Packard Enterprise", "HPE"),
            ("Micro-Star International Co., Ltd.", "MSI"),
            ("Microsoft Corporation", "Microsoft"),
            ("VMware, Inc.", "VMware"),
            ("Google", "Google"),
            ("samsung", "samsung"),
            ("The Computer Company", "The"),
        ] {
            assert_eq!(maker(reported).as_deref(), Some(want), "{reported}");
        }
        for none in [
            "",
            "  ",
            "To Be Filled By O.E.M.",
            "System manufacturer",
            "()",
        ] {
            assert_eq!(maker(none), None, "{none:?}");
        }
    }

    #[test]
    fn models() {
        for (maker, reported, want) in [
            (
                "ASUSTeK COMPUTER INC.",
                "ROG Flow Z13 GZ302EA_GZ302EA",
                "Z13",
            ),
            ("Micro Computer (HK) Tech Limited", "Venus series", "Venus"),
            ("Dell Inc.", "Latitude 7440", "7440"),
            ("Dell Inc.", "XPS 13 9340", "9340"),
            ("HP", "HP EliteBook 840 14 inch G10 Notebook PC", "840"),
            ("LENOVO", "21KC0043GE", "21KC0043GE"),
            ("LENOVO", "ThinkPad X1 Carbon Gen 12", "ThinkPad X1"),
            (
                "Microsoft Corporation",
                "Surface Laptop 5",
                "Surface Laptop 5",
            ),
            (
                "Microsoft Corporation",
                "Microsoft Surface Pro, 11th Edition",
                "Surface Pro 11th",
            ),
            ("Google", "Pixel 9", "Pixel 9"),
            ("Google", "Pixel 9 Pro XL", "Pixel 9"),
            ("samsung", "SM-S921B", "SM-S921B"),
            ("Xiaomi", "Redmi Note 13 Pro", "Redmi Note 13"),
            ("VMware, Inc.", "VMware20,1", "VMware20,1"),
            (
                "VMware, Inc.",
                "VMware Virtual Platform",
                "Virtual Platform",
            ),
            ("QEMU", "Standard PC (Q35 + ICH9, 2009)", "Standard PC"),
            ("", "Series", "Series"),
        ] {
            assert_eq!(
                model(reported, Some(maker)).as_deref(),
                Some(want),
                "{reported}"
            );
        }
        assert_eq!(model("System Product Name", None), None);
        assert_eq!(model("Pixel 9", None).as_deref(), Some("Pixel 9"));
    }
}
