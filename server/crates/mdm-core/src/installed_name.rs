// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Whether a name under Windows' Apps and features is an app a setting names by the start of its
//! name (`display_name_match: prefix`), for the agent and the server.
//!
//! Feeds often give only a package's title, and installers write more than that:
//!
//! | Title | Windows lists |
//! | --- | --- |
//! | `Notepad++` | `Notepad++ (64-bit x64)` |
//! | `Mozilla Firefox (en-US)` | `Mozilla Firefox (x64 en-US)` |
//! | `Python 3.14` | `Python 3.14.11 (64-bit)` |
//!
//! So the title counts as found when the name is the title or goes on after it with a space, a
//! bracket or a dash; when a title ending in a number goes on with `.` and a digit; and when a
//! title ending in brackets has the same words among others in the name's brackets, with at most
//! a version before them. "Mozilla Firefox (en-US)" is neither "Mozilla Firefox ESR (x64 en-US)"
//! nor "Mozilla Firefox (x64 de)".
//!
//! That finds apps. Taking one away uses the narrower [`is_to_remove`]: a title that also stands
//! for the versions after it must never remove one that somebody else installed.

use regex::escape;

/// The rule as a regular expression that Rust and PowerShell's `-match` read alike (both ignoring
/// case). `None` for an empty title, which names nothing.
pub fn pattern(title: &str) -> Option<String> {
    let title = title.trim();
    if title.is_empty() {
        return None;
    }
    let mut p = format!(r"^(?:{}(?:$|[ (\[-]", escape(title));
    if title.ends_with(|c: char| c.is_ascii_digit()) {
        p.push_str(r"|\.[0-9]");
    }
    p.push(')');
    if let Some((base, inner)) = brackets(title) {
        p.push_str(&format!(
            r"|{}(?: v?[0-9][^ ()]*)? \((?:[^()]*[ ,])?{}(?:[ ,][^()]*)?\)(?:$|[ (\[-])",
            escape(base),
            escape(inner)
        ));
    }
    p.push(')');
    Some(p)
}

/// "Mozilla Firefox (en-US)" as "Mozilla Firefox" and "en-US".
fn brackets(title: &str) -> Option<(&str, &str)> {
    let (base, inner) = title.strip_suffix(')')?.rsplit_once('(')?;
    let (base, inner) = (base.trim_end(), inner.trim());
    (!base.is_empty() && !inner.is_empty() && !inner.contains(')')).then_some((base, inner))
}

/// Whether `installed` is the app named `title`: exactly, or with `prefix` by [`pattern`].
pub fn is(title: &str, prefix: bool, installed: &str) -> bool {
    let (t, name) = (title.trim().to_lowercase(), installed.trim().to_lowercase());
    if t.is_empty() {
        return false;
    }
    if t == name {
        return true;
    }
    // Most names start differently: those need no expression.
    let base = brackets(&t).map_or(t.as_str(), |(base, _)| base);
    prefix
        && name.starts_with(base)
        && pattern(&t)
            .and_then(|p| regex::Regex::new(&p).ok())
            .is_some_and(|r| r.is_match(&name))
}

/// Whether a setting that takes away the app named `title` means `installed`: exactly, or with
/// `prefix` a name that goes on after the title with a space, a bracket or a dash. Nothing else
/// counts, so "Python 3.14" doesn't remove "Python 3.14.11 (64-bit)". The agent's PowerShell
/// compares the same way (`listed_to_remove` in its `plugins/applications.rs`).
pub fn is_to_remove(title: &str, prefix: bool, installed: &str) -> bool {
    let (t, name) = (title.to_lowercase(), installed.to_lowercase());
    !t.is_empty()
        && (t == name
            || (prefix
                && name
                    .strip_prefix(&t)
                    .is_some_and(|r| r.starts_with([' ', '(', '[', '-']))))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_that_go_on_after_the_title() {
        for (title, name) in [
            ("Notepad++", "Notepad++ (64-bit x64)"),
            ("WinMerge", "WinMerge 2.16.60.2 x64"),
            ("notepad++", "NOTEPAD++"),
            ("App", "App-Suite"),
            ("App", "App[x64]"),
            // Mozilla's installers: "<name> (<processor> <language>)".
            ("Mozilla Firefox (en-US)", "Mozilla Firefox (x64 en-US)"),
            ("Mozilla Firefox (en-US)", "Mozilla Firefox (AArch64 en-US)"),
            ("Mozilla Firefox (en-US)", "Mozilla Firefox (en-US)"),
            (
                "Mozilla Firefox (en-US)",
                "Mozilla Firefox 88.0 (x64 en-US)",
            ),
            ("Mozilla Firefox ESR (de)", "Mozilla Firefox ESR (x86 de)"),
            ("Tool (x64)", "Tool 1.2.3 (x64)"),
            ("Tool (x64)", "Tool (x64, German)"),
            ("Python 3.14", "Python 3.14.11 (64-bit)"),
        ] {
            assert!(is(title, true, name), "{title} is {name}");
        }
    }

    #[test]
    fn other_apps_with_a_similar_name() {
        for (title, name) in [
            ("Note", "Notepad++"),
            ("", "Notepad++"),
            ("Mozilla Firefox (en-US)", "Mozilla Firefox ESR (x64 en-US)"),
            ("Mozilla Firefox (en-US)", "Mozilla Firefox (x64 en-GB)"),
            ("Mozilla Firefox (en-US)", "Mozilla Firefox"),
            ("Mozilla Firefox (en-US)", "Mozilla Maintenance Service"),
            ("Mozilla Firefox (is)", "Mozilla Firefox (x64 isv)"),
            ("Tool (x64)", "Tool Extras (x64)"),
            ("Python 3.1", "Python 3.14.11 (64-bit)"),
            ("Python 3.14", "Python 3.140"),
            ("App 3", "App 3.x"),
        ] {
            assert!(!is(title, true, name), "{title} is not {name}");
        }
    }

    #[test]
    fn removing_takes_only_names_that_go_on_after_the_title() {
        for (title, name) in [
            ("Notepad++", "notepad++ (64-bit x64)"),
            ("WinMerge", "WinMerge 2.16.60.2 x64"),
            ("Mozilla Firefox (en-US)", "Mozilla Firefox (en-US)"),
            ("Python 3.14", "Python 3.14 (64-bit)"),
        ] {
            assert!(is_to_remove(title, true, name), "{title} removes {name}");
        }
        // Found as the app, but never removed as it.
        for (title, name) in [
            ("Python 3.14", "Python 3.14.11 (64-bit)"),
            ("Mozilla Firefox (en-US)", "Mozilla Firefox (x64 en-US)"),
            ("Tool (x64)", "Tool 1.2.3 (x64)"),
        ] {
            assert!(is(title, true, name), "{title} is {name}");
            assert!(!is_to_remove(title, true, name), "{title} keeps {name}");
        }
        assert!(!is_to_remove("Git", false, "Git LFS"));
        assert!(!is_to_remove("", true, " App"));
    }

    #[test]
    fn an_exact_name_is_only_itself() {
        assert!(is("Git", false, "git"));
        assert!(!is("Git", false, "Git LFS"));
        assert!(!is("Tool (x64)", false, "Tool 1.2 (x64)"));
    }
}
