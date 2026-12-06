// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `env.tokens@1`: environment variables such as `GITLAB_TOKEN` (docs/design/user-settings-sync.md,
//! "Developer credentials").
//!
//! Only names on the policy's allow-list (`env_allow`, default [`DEFAULT_ALLOW`]; `*` matches
//! any run of characters) sync. The values live only in the sync store: `mydm-sync env` prints
//! them for a shell to evaluate at start (`on_demand`, nothing written to disk in plain text) and
//! `mydm-sync exec -- <command>` runs one program with them. Item value: `{"value": "…"}`.

use super::{Provider, VaultBacked};
use mdm_core::user_sync::merge::Rule;
use serde_json::Value;

pub const NAME: &str = "env.tokens@1";
/// Allowed when the policy lists none.
pub const DEFAULT_ALLOW: &[&str] = &["GITLAB_TOKEN", "GITHUB_TOKEN", "GH_TOKEN", "GL_TOKEN"];

fn rule(path: &str) -> Rule {
    if path.is_empty() || path == "/value" {
        Rule::Ask
    } else {
        Rule::NewerWins
    }
}

pub fn provider() -> Box<dyn Provider> {
    Box::new(VaultBacked { name: NAME, rule })
}

/// A shell variable name (letters, digits, underscore; not starting with a digit).
pub fn valid_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 128
        && !n.as_bytes()[0].is_ascii_digit()
        && n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn glob(pattern: &str, name: &str) -> bool {
    match pattern.split_once('*') {
        None => pattern.eq_ignore_ascii_case(name),
        Some((head, tail)) => {
            let n = name.to_ascii_uppercase();
            let (h, t) = (head.to_ascii_uppercase(), tail.to_ascii_uppercase());
            n.len() >= h.len() + t.len() && n.starts_with(&h) && {
                let rest = &n[h.len()..];
                if t.contains('*') {
                    (0..=rest.len()).any(|i| glob(&t, &rest[i..]))
                } else {
                    rest.ends_with(&t)
                }
            }
        }
    }
}

/// True when the policy lets this variable sync.
pub fn allowed(setting: &Value, name: &str) -> bool {
    if !valid_name(name) {
        return false;
    }
    let list: Vec<String> = setting["env_allow"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    if list.is_empty() {
        DEFAULT_ALLOW.iter().any(|p| glob(p, name))
    } else {
        list.iter().any(|p| glob(p, name))
    }
}

/// Shell syntax for `mydm-sync env`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shell {
    Posix,
    Fish,
    PowerShell,
    Cmd,
}

impl Shell {
    pub fn parse(s: &str) -> Option<Shell> {
        Some(match s {
            "sh" | "bash" | "zsh" | "posix" => Shell::Posix,
            "fish" => Shell::Fish,
            "powershell" | "pwsh" => Shell::PowerShell,
            "cmd" => Shell::Cmd,
            _ => return None,
        })
    }

    /// The default for this platform.
    pub fn native() -> Shell {
        if cfg!(windows) {
            Shell::PowerShell
        } else {
            Shell::Posix
        }
    }

    /// One line that sets `name` to `value`, quoted so the shell takes it literally.
    pub fn line(self, name: &str, value: &str) -> String {
        match self {
            Shell::Posix => format!("export {name}='{}'", value.replace('\'', "'\"'\"'")),
            Shell::Fish => format!(
                "set -gx {name} '{}'",
                value.replace('\\', "\\\\").replace('\'', "\\'")
            ),
            Shell::PowerShell => format!("$env:{name} = '{}'", value.replace('\'', "''")),
            // cmd has no quoting for these characters: such values are left out.
            Shell::Cmd => {
                if value.contains(['%', '"', '\n', '\r', '&', '|', '<', '>', '^']) {
                    format!("rem {name}: not representable in cmd")
                } else {
                    format!("set \"{name}={value}\"")
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn allow_list_and_patterns() {
        assert!(allowed(&json!({}), "GITLAB_TOKEN"));
        assert!(!allowed(&json!({}), "NPM_TOKEN"));
        let s = json!({"env_allow": ["NPM_TOKEN", "*_API_TOKEN"]});
        assert!(allowed(&s, "NPM_TOKEN"));
        assert!(allowed(&s, "OPENAI_API_TOKEN"));
        assert!(!allowed(&s, "GITLAB_TOKEN"));
        assert!(!allowed(&s, "BAD NAME"));
        assert!(!allowed(&s, "1X_API_TOKEN"));
    }

    #[test]
    fn values_are_quoted_for_each_shell() {
        let v = "a'b c$d";
        assert_eq!(Shell::Posix.line("T", v), "export T='a'\"'\"'b c$d'");
        assert_eq!(Shell::PowerShell.line("T", v), "$env:T = 'a''b c$d'");
        assert_eq!(Shell::Fish.line("T", v), "set -gx T 'a\\'b c$d'");
        assert!(Shell::Cmd.line("T", "x%y").starts_with("rem"));
        assert_eq!(Shell::Cmd.line("T", "xy"), "set \"T=xy\"");
    }
}
