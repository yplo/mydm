// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Why an app didn't install, in words the App Store can translate. The agents report a failure
//! as one English line ("installer exited 1603: ..."), which the console shows as it is. People
//! who use the device see the common reasons in their language: [`reason`] finds the sentence for
//! a line, the stores' catalogs (`ui/mdm-ui-core/locales`) have its translations, and what the
//! installer printed follows unchanged.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const ENDED: &str = "the installer ended with error {code}";
const NOT_STARTED: &str = "the installer couldn't be started";
const BUSY: &str = "another installation was running (error {code})";
const CANCELLED: &str = "the installation was cancelled (error {code})";
const UNREADABLE: &str = "the installation package can't be opened (error {code})";
const FORBIDDEN: &str = "this computer's rules don't allow it (error {code})";
const WRONG_COMPUTER: &str = "it isn't made for this computer (error {code})";
const OTHER_VERSION: &str = "another version is already installed (error {code})";
const NOT_DOWNLOADED: &str = "the package isn't downloaded yet";
const NO_SPACE: &str = "there isn't enough free disk space";
const RESTART_FIRST: &str = "the computer has to restart before this can be installed";
const GAVE_UP: &str = "it wasn't done after several restarts";
const NOT_FOUND: &str = "the installer finished, but the app wasn't found afterwards";
const WRONG_VERSION: &str = "version {version} is installed instead of {wanted}";
const NEEDS: &str = "{name} is needed first, and it couldn't be installed";
const NEEDS_ENDED: &str = "{name} is needed first, and its installer ended with error {code}";
const WINDOWS_UPDATE: &str = "Windows Update ended with error {code}";

/// Every sentence [`reason`] can give: the keys the stores' catalogs translate.
pub const SENTENCES: [&str; 17] = [
    ENDED,
    NOT_STARTED,
    BUSY,
    CANCELLED,
    UNREADABLE,
    FORBIDDEN,
    WRONG_COMPUTER,
    OTHER_VERSION,
    NOT_DOWNLOADED,
    NO_SPACE,
    RESTART_FIRST,
    GAVE_UP,
    NOT_FOUND,
    WRONG_VERSION,
    NEEDS,
    NEEDS_ENDED,
    WINDOWS_UPDATE,
];

/// A common reason: a sentence with `{placeholders}`, their values, and what the installer said.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reason {
    /// English, one of [`SENTENCES`].
    pub text: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub values: BTreeMap<String, String>,
    /// The installer's own output, never translated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub more: Option<String>,
}

fn said(text: &str, values: &[(&str, &str)], more: &str) -> Option<Reason> {
    Some(Reason {
        text: text.into(),
        values: values
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
        more: (!more.is_empty()).then(|| more.to_string()),
    })
}

/// The line without a colon that nothing follows (agents before 27 Dec 2026 wrote
/// "installer exited 1603:"), or nothing when the line is empty.
pub fn tidy(detail: &str) -> Option<&str> {
    let t = detail
        .trim()
        .trim_end_matches(|c: char| c == ':' || c.is_whitespace());
    (!t.is_empty()).then_some(t)
}

/// "installer exited 1603: output" as code and output.
fn exited(detail: &str) -> Option<(&str, &str)> {
    let rest = detail.strip_prefix("installer exited ")?;
    let end = rest
        .find(|c: char| c != '-' && !c.is_ascii_digit())
        .unwrap_or(rest.len());
    let (code, rest) = rest.split_at(end);
    code.parse::<i64>().ok()?;
    // The second try's own failure would only repeat the first.
    let rest = rest
        .split(" (with the packages from MyDM")
        .next()
        .unwrap_or_default();
    Some((
        code,
        rest.trim_matches(|c: char| c == ':' || c.is_whitespace()),
    ))
}

fn no_space(detail: &str) -> bool {
    let d = detail.to_lowercase();
    [
        "no space left on device",
        "not enough space on the disk",
        "not enough disk space",
        "enough free space",
        "more space needed on the",
    ]
    .iter()
    .any(|s| d.contains(s))
}

/// The common reason a failure's line stands for; `None` for any other, which is shown as it is.
pub fn reason(detail: &str) -> Option<Reason> {
    let d = tidy(detail)?;
    if no_space(d) {
        return said(NO_SPACE, &[], "");
    }
    if let Some((code, more)) = exited(d) {
        // Windows Installer's own codes (msiexec, and the EXE installers that pass them on);
        // programs on Linux and FreeBSD end with 255 at most.
        let text = match code {
            // The system's error, not the installer's.
            "-1" if more.contains("(os error ") => return said(NOT_STARTED, &[], more),
            "1602" => CANCELLED,
            "1618" => BUSY,
            "1619" | "1620" => UNREADABLE,
            "1625" => FORBIDDEN,
            "1633" => WRONG_COMPUTER,
            "1638" => OTHER_VERSION,
            _ => ENDED,
        };
        return said(text, &[("code", code)], more);
    }
    if d.starts_with(RESTART_FIRST) {
        return said(RESTART_FIRST, &[], "");
    }
    if d == "waiting for the package to download" {
        return said(NOT_DOWNLOADED, &[], "");
    }
    if d == GAVE_UP {
        return said(GAVE_UP, &[], "");
    }
    if let Some(code) = d.strip_prefix("Windows Update error ") {
        return said(WINDOWS_UPDATE, &[("code", code)], "");
    }
    // What the admin can do about it is in the console.
    if d.starts_with("the installer finished but ")
        || d.starts_with("the installer finished, but the MSI registered no product")
        || d.starts_with("after the upgrade ") && d.ends_with(" is no longer detected")
    {
        return said(NOT_FOUND, &[], "");
    }
    if let Some((version, wanted)) = d
        .strip_prefix("installed, but the version is ")
        .and_then(|r| r.strip_suffix(')')?.split_once(" (wanted "))
    {
        let values = [("version", version), ("wanted", wanted)];
        return said(WRONG_VERSION, &values, "");
    }
    // A component the app asks for (a runtime): "needs <name>: <why>".
    let (name, why) = d.strip_prefix("needs ")?.split_once(": ")?;
    match exited(why) {
        Some((code, more)) => said(NEEDS_ENDED, &[("name", name), ("code", code)], more),
        None => said(NEEDS, &[("name", name)], why),
    }
}

/// Tidies a failure's line and adds its common reason, for the stores.
pub(crate) fn explain(detail: &mut Option<String>) -> Option<Reason> {
    *detail = detail.as_deref().and_then(tidy).map(String::from);
    reason(detail.as_deref()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shown(detail: &str) -> String {
        let r = reason(detail).unwrap_or_else(|| panic!("no reason for {detail:?}"));
        assert!(SENTENCES.contains(&r.text.as_str()), "{}", r.text);
        let mut s = r.text;
        for (k, v) in &r.values {
            s = s.replace(&format!("{{{k}}}"), v);
        }
        assert!(!s.contains('{'), "{s}");
        match r.more {
            Some(m) => format!("{s}: {m}"),
            None => s,
        }
    }

    #[test]
    fn an_installer_that_prints_nothing_leaves_no_colon() {
        for d in [
            "installer exited 1603: ",
            "installer exited 1603:",
            "installer exited 1603",
        ] {
            assert_eq!(shown(d), "the installer ended with error 1603");
        }
        assert_eq!(tidy("exit code 7: "), Some("exit code 7"));
        assert_eq!(tidy(" : "), None);
    }

    #[test]
    fn what_the_installer_printed_stays() {
        assert_eq!(
            shown("installer exited 100: E: Unable to locate package foo"),
            "the installer ended with error 100: E: Unable to locate package foo"
        );
        assert_eq!(
            shown("installer exited 1: broken (with the packages from MyDM: installer exited 2)"),
            "the installer ended with error 1: broken"
        );
        assert_eq!(
            shown("installer exited -1: No such file or directory (os error 2)"),
            "the installer couldn't be started: No such file or directory (os error 2)"
        );
        // An EXE that ends with -1 did start.
        assert_eq!(
            shown("installer exited -1"),
            "the installer ended with error -1"
        );
    }

    #[test]
    fn common_reasons_are_told_apart() {
        for (detail, want) in [
            (
                "installer exited 1618",
                "another installation was running (error 1618)",
            ),
            (
                "installer exited 1638",
                "another version is already installed (error 1638)",
            ),
            (
                "E: You don't have enough free space in /var/cache/apt/archives/.",
                NO_SPACE,
            ),
            (
                "There is not enough space on the disk. (os error 112)",
                NO_SPACE,
            ),
            (
                "the computer has to restart before this can be installed (installer exited 1641)",
                RESTART_FIRST,
            ),
            (GAVE_UP, GAVE_UP),
            (
                "Windows Update error 0x80070643",
                "Windows Update ended with error 0x80070643",
            ),
            ("waiting for the package to download", NOT_DOWNLOADED),
            (
                "the installer finished but 7-Zip is not detected",
                NOT_FOUND,
            ),
            ("after the upgrade 7-Zip is no longer detected", NOT_FOUND),
            (
                "installed, but the version is 1.0 (wanted 2.0)",
                "version 1.0 is installed instead of 2.0",
            ),
            (
                "needs Visual C++ 2015-2022: installer exited 1603:",
                "Visual C++ 2015-2022 is needed first, and its installer ended with error 1603",
            ),
            (
                "needs .NET 8: unknown format \"x\"",
                ".NET 8 is needed first, and it couldn't be installed: unknown format \"x\"",
            ),
        ] {
            assert_eq!(shown(detail), want);
        }
        for other in ["exit code 1603", "installer exited", "", "disk full"] {
            assert_eq!(reason(other), None, "{other:?}");
        }
    }
}
