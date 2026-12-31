// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `desktop.hosts_entries@1`: names the device looks up in its hosts file first
//! (docs/design/time-synchronization-optional.md, "Time server names"; owner approved 30 Dec 2026),
//! so that programs which ask for `time.windows.com` or `pool.ntp.org` by name reach MyDM's time
//! service. An entry's address is an IP, or `mydm`: MyDM's own address, looked up every round the
//! way the agent reaches the server (`net::resolve_blocking`), so the entries follow it like a
//! CNAME would; hosts files can only hold addresses.
//!
//! The agent writes one marked block (`# BEGIN MyDM` … `# END MyDM`) and nothing else of the file.
//! It is checked every round and written only when it differs: the address changed, or someone
//! edited the block. When MyDM's address can't be found, the block stays as it was. Removing the
//! setting takes the block out. An entry may never name MyDM's own server address, so the agent
//! can't send itself elsewhere. The file is one every program reads: written 0644 (`Sys::write`).

use super::{Applied, Plugin};
use crate::sys::Sys;
use mdm_core::policy::SettingState;
use mdm_core::Platform;
use serde_json::{json, Value};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

pub struct HostsEntries;

pub const SETTING: &str = "desktop.hosts_entries";
const BEGIN: &str =
    "# BEGIN MyDM (desktop.hosts_entries@1): written by the MyDM agent; changes here are undone";
const END: &str = "# END MyDM";
/// At most this many names.
const MAX_ENTRIES: usize = 50;

/// One wanted entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    /// `None`: MyDM's own address.
    pub address: Option<IpAddr>,
}

fn valid_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 253
        && !n.eq_ignore_ascii_case("localhost")
        && n.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

pub fn parse(v: &Value) -> Result<Vec<Entry>, String> {
    let list = v["entries"].as_array().ok_or("`entries` is missing")?;
    if list.len() > MAX_ENTRIES {
        return Err(format!("at most {MAX_ENTRIES} entries"));
    }
    list.iter()
        .map(|e| {
            let name = e["name"]
                .as_str()
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase();
            if !valid_name(&name) {
                return Err(format!(
                    "`{name}` is not a host name this setting may change"
                ));
            }
            let address = match e["address"].as_str().unwrap_or("mydm").trim() {
                "mydm" => None,
                a => Some(
                    a.parse()
                        .map_err(|_| format!("`{a}` is neither `mydm` nor an IP address"))?,
                ),
            };
            Ok(Entry { name, address })
        })
        .collect()
}

/// The block's lines for these entries, with MyDM's addresses; `None` when an entry needs MyDM's
/// address and none is known.
pub fn lines(entries: &[Entry], mydm: &[IpAddr]) -> Option<Vec<String>> {
    let mut out = vec![];
    for e in entries {
        match e.address {
            Some(a) => out.push(format!("{a}\t{}", e.name)),
            None if mydm.is_empty() => return None,
            None => out.extend(mydm.iter().map(|a| format!("{a}\t{}", e.name))),
        }
    }
    Some(out)
}

/// `text` without the agent's block (and the block's own lines), keeping the rest as it was.
pub fn without_block(text: &str) -> String {
    let mut out = vec![];
    let mut inside = false;
    for l in text.lines() {
        if l.trim_start().starts_with("# BEGIN MyDM") {
            inside = true;
            continue;
        }
        if inside {
            if l.trim() == END {
                inside = false;
            }
            continue;
        }
        out.push(l);
    }
    let mut s = out.join("\n");
    if !s.is_empty() {
        s.push('\n');
    }
    s
}

/// `text` with the block holding `block` (none: the block is taken out), in `nl` line endings.
pub fn with_block(text: &str, block: Option<&[String]>, nl: &str) -> String {
    let mut s = without_block(text);
    if let Some(b) = block.filter(|b| !b.is_empty()) {
        s.push_str(BEGIN);
        s.push('\n');
        for l in b {
            s.push_str(l);
            s.push('\n');
        }
        s.push_str(END);
        s.push('\n');
    }
    if nl == "\r\n" {
        s.replace('\n', "\r\n")
    } else {
        s
    }
}

fn hosts_path(sys: &dyn Sys) -> PathBuf {
    if sys.platform() == Platform::Windows {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        PathBuf::from(root).join(r"System32\drivers\etc\hosts")
    } else {
        PathBuf::from("/etc/hosts")
    }
}

/// MyDM's server host and its addresses now (IPv4 first, at most one of each family).
fn mydm() -> (Option<String>, Vec<IpAddr>) {
    let dir = crate::state::default_dir();
    let Some(server) = crate::state::Store::new(&dir)
        .load()
        .ok()
        .flatten()
        .map(|s| s.server)
    else {
        return (None, vec![]);
    };
    let Some((host, port)) = reqwest::Url::parse(&server).ok().and_then(|u| {
        Some((
            u.host_str()?.trim_matches(['[', ']']).to_string(),
            u.port_or_known_default()?,
        ))
    }) else {
        return (None, vec![]);
    };
    let found: Vec<IpAddr> = crate::net::resolve_blocking(&host, port)
        .map(|a| a.into_iter().map(|s| s.ip()).collect())
        .unwrap_or_default();
    let mut out = vec![];
    out.extend(found.iter().find(|a| a.is_ipv4()));
    out.extend(found.iter().find(|a| a.is_ipv6()));
    (Some(host), out)
}

impl Plugin for HostsEntries {
    fn name(&self) -> &'static str {
        SETTING
    }
    fn majors(&self) -> &'static [u32] {
        &[1]
    }
    fn platforms(&self) -> &'static [Platform] {
        &[Platform::Windows, Platform::Linux]
    }
    fn apply(&self, sys: &dyn Sys, _id: &str, value: &Value, prev: Option<&Value>) -> Applied {
        let entries = match parse(value) {
            Ok(e) => e,
            Err(e) => return Applied::failed(e, prev.cloned()),
        };
        let (host, addrs) = mydm();
        if let Some(h) = &host {
            if entries.iter().any(|e| e.name.eq_ignore_ascii_case(h)) {
                return Applied::failed(
                    format!("`{h}` is MyDM's own address: it can't be changed here"),
                    prev.cloned(),
                );
            }
        }
        let path = hosts_path(sys);
        let text = match sys.read_string(Path::new(&path)) {
            Ok(t) => t.unwrap_or_default(),
            Err(e) => {
                return Applied::failed(format!("reading {}: {e}", path.display()), prev.cloned())
            }
        };
        let Some(block) = lines(&entries, &addrs) else {
            // Not known now (offline, or not resolvable): what is there stays.
            let state = if text.contains("# BEGIN MyDM") {
                SettingState::Compliant
            } else {
                SettingState::Pending
            };
            return Applied {
                state,
                detail: Some(
                    "MyDM's address can't be looked up now: the entries stay as they are".into(),
                ),
                record: prev.cloned().or(Some(json!({"block": true}))),
            };
        };
        let nl = if text.contains("\r\n") || sys.platform() == Platform::Windows {
            "\r\n"
        } else {
            "\n"
        };
        let want = with_block(&text, Some(&block), nl);
        if want == text {
            return Applied::ok(false, Some(json!({"block": true})));
        }
        match sys.write(Path::new(&path), want.as_bytes(), 0o644) {
            Ok(()) => Applied::ok(true, Some(json!({"block": true}))),
            Err(e) => Applied::failed(format!("writing {}: {e}", path.display()), prev.cloned()),
        }
    }
    fn remove(&self, sys: &dyn Sys, _record: &Value) -> Result<(), String> {
        let path = hosts_path(sys);
        let Ok(Some(text)) = sys.read_string(Path::new(&path)) else {
            return Ok(());
        };
        if !text.contains("# BEGIN MyDM") {
            return Ok(());
        }
        let nl = if text.contains("\r\n") { "\r\n" } else { "\n" };
        sys.write(
            Path::new(&path),
            with_block(&text, None, nl).as_bytes(),
            0o644,
        )
        .map_err(|e| format!("writing {}: {e}", path.display()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entries_point_at_mydm_or_an_address() {
        let e = parse(&json!({"entries": [{"name": "time.windows.com"}, {"name": "Pool.NTP.org", "address": "mydm"},
            {"name": "ntp.example.org", "address": "192.0.2.7"}]}))
        .unwrap();
        assert_eq!(e[1].name, "pool.ntp.org");
        let mydm: Vec<IpAddr> = vec![
            "192.0.2.10".parse().unwrap(),
            "2001:db8::10".parse().unwrap(),
        ];
        assert_eq!(
            lines(&e, &mydm).unwrap(),
            [
                "192.0.2.10\ttime.windows.com",
                "2001:db8::10\ttime.windows.com",
                "192.0.2.10\tpool.ntp.org",
                "2001:db8::10\tpool.ntp.org",
                "192.0.2.7\tntp.example.org"
            ]
        );
        assert!(
            lines(&e, &[]).is_none(),
            "MyDM's address unknown: nothing to write"
        );
        for bad in [
            json!({"name": "localhost"}),
            json!({"name": "a b"}),
            json!({"name": "x.org", "address": "here"}),
        ] {
            assert!(parse(&json!({"entries": [bad]})).is_err());
        }
    }

    #[test]
    fn only_the_block_changes_and_it_comes_out_again() {
        let file = "127.0.0.1\tlocalhost\n10.0.0.5\tprinter.lan\n";
        let one = with_block(
            file,
            Some(&["192.0.2.10\ttime.windows.com".to_string()]),
            "\n",
        );
        assert!(one.starts_with(file));
        assert!(one.contains("# BEGIN MyDM") && one.ends_with("# END MyDM\n"));
        // A new address replaces the block; nothing is added twice.
        let two = with_block(
            &one,
            Some(&["192.0.2.11\ttime.windows.com".to_string()]),
            "\n",
        );
        assert_eq!(two.matches("# BEGIN MyDM").count(), 1);
        assert!(two.contains("192.0.2.11") && !two.contains("192.0.2.10"));
        assert_eq!(with_block(&two, None, "\n"), file);
        // Windows keeps its line endings.
        assert!(
            with_block(file, Some(&["192.0.2.10\tx.org".to_string()]), "\r\n")
                .contains("x.org\r\n")
        );
    }

    #[test]
    fn a_round_writes_the_block_once_and_removing_takes_it_out() {
        let sys = crate::sys::FakeSys::new(Platform::Linux);
        sys.put("/etc/hosts", "127.0.0.1\tlocalhost\n");
        let v = json!({"entries": [{"name": "ntp.example.org", "address": "192.0.2.7"}]});
        let a = HostsEntries.apply(&sys, "time", &v, None);
        assert_eq!(a.state, SettingState::Applied, "{:?}", a.detail);
        let text = sys.read_string(Path::new("/etc/hosts")).unwrap().unwrap();
        assert!(text.contains("192.0.2.7\tntp.example.org"));
        let again = HostsEntries.apply(&sys, "time", &v, a.record.as_ref());
        assert_eq!(
            again.state,
            SettingState::Compliant,
            "unchanged: not written again"
        );
        HostsEntries
            .remove(&sys, a.record.as_ref().unwrap())
            .unwrap();
        assert_eq!(
            sys.read_string(Path::new("/etc/hosts")).unwrap().unwrap(),
            "127.0.0.1\tlocalhost\n"
        );
    }
}
