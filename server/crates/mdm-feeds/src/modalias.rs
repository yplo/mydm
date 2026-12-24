// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The hardware a Linux package's kernel modules declare (docs/design/driver-updates-on-every-platform.md):
//! Debian and Ubuntu write `Modaliases: module(pattern, pattern), module2(pattern)` in the
//! `Packages` index, rpm repositories `Provides: modalias(pattern)` (ELRepo's `kmod-*`, RPM
//! Fusion's `akmod-*`). Patterns are kept as written, to be matched as modprobe matches them
//! (`mdm_core::drivers::id_matches`).

/// Patterns per package at most; firmware packages list hundreds of devices.
pub const MAX_PATTERNS: usize = 2_000;

/// Whether a pattern is worth keeping: a bus prefix, printable, bounded, and not a bare `*` that
/// would fit every device.
fn keep(p: &str) -> bool {
    let p = p.trim();
    p.len() >= 5
        && p.len() <= 256
        && p.is_ascii()
        && !p.chars().any(|c| c.is_ascii_control() || c.is_whitespace())
        && p.split_once(':').is_some_and(|(bus, rest)| {
            !bus.is_empty()
                && bus.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                && !rest.chars().all(|c| c == '*')
        })
}

fn finish(mut v: Vec<String>) -> Vec<String> {
    v.sort();
    v.dedup();
    v.truncate(MAX_PATTERNS);
    v
}

/// `nvidia(pci:v000010DEd00001E84sv*sd*bc03sc*i*, pci:v…), nvidia_drm(…)` → the patterns.
pub fn of_apt(field: &str) -> Vec<String> {
    let mut out = vec![];
    let mut rest = field;
    while let Some(open) = rest.find('(') {
        let Some(close) = rest[open..].find(')') else {
            break;
        };
        out.extend(
            rest[open + 1..open + close]
                .split(',')
                .map(str::trim)
                .filter(|p| keep(p))
                .map(str::to_string),
        );
        rest = &rest[open + close + 1..];
    }
    finish(out)
}

/// The patterns among an rpm package's provides (one per line, as `rpm::RpmPackage::provides`
/// keeps them: `modalias(pci:v…) = 1.0` or plain).
pub fn of_rpm(provides: &str) -> Vec<String> {
    finish(
        provides
            .lines()
            .filter_map(|l| l.trim().strip_prefix("modalias("))
            .filter_map(|l| l.rsplit_once(')').map(|(p, _)| p.trim()))
            .filter(|p| keep(p))
            .map(str::to_string)
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apt_field() {
        let f = "nvidia(pci:v000010DEd00001E84sv*sd*bc03sc*i*, pci:v000010DEd00001F08sv*sd*bc03sc*i*), \
                 nvidia_drm(pci:v000010DEd*sv*sd*bc03sc*i*), junk(*), bad(pci:*), (no:module)";
        assert_eq!(
            of_apt(f),
            [
                "no:module",
                "pci:v000010DEd*sv*sd*bc03sc*i*",
                "pci:v000010DEd00001E84sv*sd*bc03sc*i*",
                "pci:v000010DEd00001F08sv*sd*bc03sc*i*",
            ]
        );
        assert!(of_apt("nvidia(pci:v1").is_empty(), "unclosed");
        assert!(of_apt("").is_empty());
    }

    #[test]
    fn rpm_provides() {
        let p = "kmod-r8125 = 9.014.01-1.el10_0\nmodalias(pci:v000010ECd00008125sv*sd*bc*sc*i*)\n\
                 modalias(pci:v000010ECd00003000sv*sd*bc*sc*i*) = 9.014.01\nkernel-modules >= 6.12\n\
                 modalias(*)\n/usr/lib/modules/x/r8125.ko";
        assert_eq!(
            of_rpm(p),
            [
                "pci:v000010ECd00003000sv*sd*bc*sc*i*",
                "pci:v000010ECd00008125sv*sd*bc*sc*i*"
            ]
        );
    }
}
