// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `git.credentials@1`: git logins over HTTPS (docs/design/user-settings-sync.md, "Developer
//! credentials").
//!
//! `mydm-sync git-credential get|store|erase` is a git credential helper (git's helper protocol:
//! `key=value` lines on standard input, an empty line or the end ends them), added to the person's
//! global git config after any helper already there. `get` answers from the synced logins, `store`
//! adds or updates one, `erase` deletes it. Item key: `<protocol>://<host>[/<path>]` and the user
//! name on a second line; value: `{protocol, host, path?, username, password}`.

use super::{Provider, VaultBacked};
use mdm_core::user_sync::merge::Rule;
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;

pub const NAME: &str = "git.credentials@1";

fn rule(path: &str) -> Rule {
    if path.is_empty() || path == "/password" {
        Rule::Ask
    } else {
        Rule::NewerWins
    }
}

pub fn provider() -> Box<dyn Provider> {
    Box::new(VaultBacked { name: NAME, rule })
}

/// A request or answer in git's credential helper protocol.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Cred {
    pub protocol: String,
    pub host: String,
    pub path: Option<String>,
    pub username: Option<String>,
    pub password: Option<String>,
}

impl Cred {
    /// Parses helper input; unknown attributes are ignored, as git's own helpers do.
    pub fn parse(input: &str) -> Cred {
        let mut c = Cred::default();
        for line in input.lines() {
            if line.is_empty() {
                break;
            }
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            match k {
                "protocol" => c.protocol = v.to_string(),
                "host" => c.host = v.to_string(),
                "path" => c.path = Some(v.to_string()).filter(|p| !p.is_empty()),
                "username" => c.username = Some(v.to_string()),
                "password" => c.password = Some(v.to_string()),
                "url" => {
                    if let Some((proto, rest)) = v.split_once("://") {
                        c.protocol = proto.to_string();
                        let rest = rest.rsplit_once('@').map(|(_, h)| h).unwrap_or(rest);
                        match rest.split_once('/') {
                            Some((h, p)) => {
                                c.host = h.to_string();
                                c.path = Some(p.to_string()).filter(|p| !p.is_empty());
                            }
                            None => c.host = rest.to_string(),
                        }
                    }
                }
                _ => {}
            }
        }
        c
    }

    /// Only HTTPS (and HTTP to a host on the person's network): never other schemes.
    pub fn syncable(&self) -> bool {
        matches!(self.protocol.as_str(), "https" | "http")
            && !self.host.is_empty()
            && !self.host.contains(['\n', '\r', '\0'])
    }

    fn origin(&self) -> String {
        match &self.path {
            Some(p) => format!("{}://{}/{p}", self.protocol, self.host),
            None => format!("{}://{}", self.protocol, self.host),
        }
    }

    pub fn key(&self) -> String {
        format!(
            "{}\n{}",
            self.origin(),
            self.username.as_deref().unwrap_or("")
        )
    }

    pub fn to_value(&self) -> Value {
        let mut m = Map::new();
        m.insert("protocol".into(), json!(self.protocol));
        m.insert("host".into(), json!(self.host));
        if let Some(p) = &self.path {
            m.insert("path".into(), json!(p));
        }
        m.insert(
            "username".into(),
            json!(self.username.clone().unwrap_or_default()),
        );
        m.insert(
            "password".into(),
            json!(self.password.clone().unwrap_or_default()),
        );
        Value::Object(m)
    }

    fn from_value(v: &Value) -> Cred {
        Cred {
            protocol: v["protocol"].as_str().unwrap_or_default().into(),
            host: v["host"].as_str().unwrap_or_default().into(),
            path: v["path"].as_str().map(str::to_string),
            username: v["username"].as_str().map(str::to_string),
            password: v["password"].as_str().map(str::to_string),
        }
    }

    /// The helper's answer lines.
    pub fn answer(&self) -> String {
        let mut out = String::new();
        if let Some(u) = &self.username {
            out += &format!("username={u}\n");
        }
        if let Some(p) = &self.password {
            out += &format!("password={p}\n");
        }
        out
    }
}

/// The best stored login for a `get` request: same protocol and host, the same path (or a stored
/// login without a path), and the asked-for user name if there is one.
pub fn find(stored: &BTreeMap<String, Value>, q: &Cred) -> Option<Cred> {
    let mut best: Option<(u8, Cred)> = None;
    for v in stored.values() {
        let c = Cred::from_value(v);
        if c.protocol != q.protocol || !c.host.eq_ignore_ascii_case(&q.host) {
            continue;
        }
        if q.username
            .as_ref()
            .is_some_and(|u| c.username.as_ref() != Some(u))
        {
            continue;
        }
        let score = match (&c.path, &q.path) {
            (Some(a), Some(b)) if a == b => 2,
            (None, _) => 1,
            _ => continue,
        };
        if best.as_ref().is_none_or(|(s, _)| score > *s) {
            best = Some((score, c));
        }
    }
    best.map(|(_, c)| c)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helper_protocol_round_trip() {
        let c =
            Cred::parse("protocol=https\nhost=gitlab.example\nusername=alice\npassword=s3cret\n\n");
        assert!(c.syncable());
        assert_eq!(c.key(), "https://gitlab.example\nalice");
        let mut stored = BTreeMap::new();
        stored.insert(c.key(), c.to_value());
        let q = Cred::parse("protocol=https\nhost=GitLab.example\n");
        let hit = find(&stored, &q).unwrap();
        assert_eq!(hit.answer(), "username=alice\npassword=s3cret\n");
        let other = Cred::parse("protocol=https\nhost=gitlab.example\nusername=bob\n");
        assert!(find(&stored, &other).is_none());
        let url = Cred::parse("url=https://bob@github.com/org/repo.git\n");
        assert_eq!(url.host, "github.com");
        assert_eq!(url.path.as_deref(), Some("org/repo.git"));
        assert!(!Cred::parse("protocol=ssh\nhost=x\n").syncable());
    }

    #[test]
    fn a_path_specific_login_wins() {
        let mut stored = BTreeMap::new();
        for (p, pw) in [(None, "general"), (Some("team/repo"), "specific")] {
            let c = Cred {
                protocol: "https".into(),
                host: "h".into(),
                path: p.map(str::to_string),
                username: Some("u".into()),
                password: Some(pw.into()),
            };
            stored.insert(c.key(), c.to_value());
        }
        let q = Cred::parse("protocol=https\nhost=h\npath=team/repo\n");
        assert_eq!(
            find(&stored, &q).unwrap().password.as_deref(),
            Some("specific")
        );
        let q = Cred::parse("protocol=https\nhost=h\npath=other\n");
        assert_eq!(
            find(&stored, &q).unwrap().password.as_deref(),
            Some("general")
        );
    }
}
