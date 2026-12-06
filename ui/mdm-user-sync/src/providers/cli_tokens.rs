// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `cli.tokens@1`: the sign-in token of GitHub's `gh` and GitLab's `glab` per host
//! (docs/design/user-settings-sync.md, "Developer credentials").
//!
//! The tools keep their tokens in the OS keyring or their own config files, in formats that change
//! between releases, so this provider only goes through the tools themselves: hosts come from
//! their config files (`gh`'s `hosts.yml`, the `hosts:` section of `glab`'s `config.yml`), the
//! token from `gh auth token --hostname <host>` and `glab config get token --host <host>`, and a
//! synced token is handed to `gh auth login --with-token` / `glab auth login --stdin` on standard
//! input (never as an argument). A token removed on another device doesn't sign this one out: the
//! person signs out here themselves. Item key `gh|<host>` or `glab|<host>`; value `{"token": …}`.

use super::{Context, Entry, Provider};
use anyhow::{bail, Context as _, Result};
use mdm_core::user_sync::merge::Rule;
use mdm_core::user_sync::ItemPlain;
use serde_json::json;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

pub const NAME: &str = "cli.tokens@1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tool {
    Gh,
    Glab,
}

impl Tool {
    fn id(self) -> &'static str {
        match self {
            Tool::Gh => "gh",
            Tool::Glab => "glab",
        }
    }

    fn parse(s: &str) -> Option<Tool> {
        match s {
            "gh" => Some(Tool::Gh),
            "glab" => Some(Tool::Glab),
            _ => None,
        }
    }

    /// Config files that list the hosts.
    fn config_files(self) -> Vec<PathBuf> {
        let var = |n: &str| std::env::var_os(n).map(PathBuf::from);
        let config = var("XDG_CONFIG_HOME").or_else(|| var("HOME").map(|h| h.join(".config")));
        match self {
            Tool::Gh => {
                let mut dirs = vec![];
                if let Some(d) = var("GH_CONFIG_DIR") {
                    dirs.push(d);
                }
                if cfg!(windows) {
                    if let Some(a) = var("APPDATA") {
                        dirs.push(a.join("GitHub CLI"));
                    }
                }
                if let Some(c) = &config {
                    dirs.push(c.join("gh"));
                }
                dirs.into_iter().map(|d| d.join("hosts.yml")).collect()
            }
            Tool::Glab => {
                let mut dirs = vec![];
                if let Some(d) = var("GLAB_CONFIG_DIR") {
                    dirs.push(d);
                }
                if cfg!(windows) {
                    for v in ["APPDATA", "LOCALAPPDATA"] {
                        if let Some(a) = var(v) {
                            dirs.push(a.join("glab-cli"));
                        }
                    }
                }
                if let Some(c) = &config {
                    dirs.push(c.join("glab-cli"));
                }
                dirs.into_iter().map(|d| d.join("config.yml")).collect()
            }
        }
    }
}

/// A host name as the tools take it (letters, digits, dots, dashes, an optional port).
pub fn valid_host(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && !h.starts_with('-')
        && h.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'))
}

/// Top-level keys of `gh`'s `hosts.yml`.
pub fn gh_hosts(yaml: &str) -> Vec<String> {
    yaml.lines()
        .filter(|l| !l.starts_with([' ', '\t', '#', '-']))
        .filter_map(|l| l.trim_end().strip_suffix(':'))
        .map(|h| h.trim_matches(['"', '\'']).to_string())
        .filter(|h| valid_host(h))
        .collect()
}

/// Keys one level under `hosts:` in `glab`'s `config.yml`.
pub fn glab_hosts(yaml: &str) -> Vec<String> {
    let mut out = vec![];
    let mut inside = false;
    let mut indent: Option<usize> = None;
    for l in yaml.lines() {
        if l.trim().is_empty() || l.trim_start().starts_with('#') {
            continue;
        }
        let ind = l.len() - l.trim_start().len();
        if ind == 0 {
            inside = l.trim_end() == "hosts:";
            indent = None;
            continue;
        }
        if !inside {
            continue;
        }
        let i = *indent.get_or_insert(ind);
        if ind == i {
            if let Some(h) = l.trim().strip_suffix(':') {
                let h = h.trim_matches(['"', '\'']);
                if valid_host(h) {
                    out.push(h.to_string());
                }
            }
        }
    }
    out
}

fn run(program: &str, args: &[&str], input: Option<&str>) -> Result<String> {
    let mut c = Command::new(program);
    c.args(args)
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = c
        .spawn()
        .with_context(|| format!("{program} isn't installed"))?;
    if let Some(t) = input {
        let mut si = child.stdin.take().context("no stdin")?;
        si.write_all(t.as_bytes())?;
        si.write_all(b"\n")?;
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        bail!(
            "{program} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

pub struct CliTokens;

impl CliTokens {
    fn hosts(tool: Tool) -> Vec<String> {
        let mut hosts: Vec<String> = tool
            .config_files()
            .iter()
            .filter_map(|p| std::fs::read_to_string(p).ok())
            .flat_map(|t| match tool {
                Tool::Gh => gh_hosts(&t),
                Tool::Glab => glab_hosts(&t),
            })
            .collect();
        hosts.sort();
        hosts.dedup();
        hosts
    }

    fn token(tool: Tool, host: &str) -> Option<String> {
        let t = match tool {
            Tool::Gh => run("gh", &["auth", "token", "--hostname", host], None),
            Tool::Glab => run("glab", &["config", "get", "token", "--host", host], None),
        }
        .ok()?;
        (!t.is_empty() && !t.contains(['\n', '\r', ' '])).then_some(t)
    }
}

impl Provider for CliTokens {
    fn name(&self) -> &'static str {
        NAME
    }

    fn rule(&self, path: &str) -> Rule {
        if path.is_empty() || path == "/token" {
            Rule::Ask
        } else {
            Rule::NewerWins
        }
    }

    fn read(&self, _cx: &mut Context) -> Result<Vec<Entry>> {
        let mut out = vec![];
        for tool in [Tool::Gh, Tool::Glab] {
            for host in CliTokens::hosts(tool) {
                if let Some(t) = CliTokens::token(tool, &host) {
                    out.push(Entry::new(
                        format!("{}|{host}", tool.id()),
                        json!({ "token": t }),
                    ));
                }
            }
        }
        Ok(out)
    }

    fn write(&self, _cx: &mut Context, item: &ItemPlain) -> Result<()> {
        let (tool, host) = item.key.split_once('|').context("bad key")?;
        let tool = Tool::parse(tool).context("unknown tool")?;
        if !valid_host(host) {
            bail!("bad host name");
        }
        let token = item.value["token"].as_str().context("no token")?;
        if token.is_empty() || token.contains(['\n', '\r']) {
            bail!("bad token");
        }
        if CliTokens::token(tool, host).as_deref() == Some(token) {
            return Ok(());
        }
        match tool {
            Tool::Gh => run(
                "gh",
                &["auth", "login", "--hostname", host, "--with-token"],
                Some(token),
            ),
            Tool::Glab => run(
                "glab",
                &["auth", "login", "--hostname", host, "--stdin"],
                Some(token),
            ),
        }
        .map(|_| ())
    }

    fn delete(&self, _cx: &mut Context, _key: &str) -> Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts_from_the_config_files() {
        let gh = "github.com:\n    users:\n        alice:\n    user: alice\n    git_protocol: https\nghe.example.com:\n    user: bob\n";
        assert_eq!(gh_hosts(gh), vec!["github.com", "ghe.example.com"]);
        let glab = "git_protocol: ssh\nhosts:\n    gitlab.com:\n        token: x\n        api_host: gitlab.com\n    git.example.org:8443:\n        token: y\nno_prompt: false\n";
        assert_eq!(glab_hosts(glab), vec!["gitlab.com", "git.example.org:8443"]);
        assert!(!valid_host("-evil"));
        assert!(!valid_host("a b"));
    }
}
