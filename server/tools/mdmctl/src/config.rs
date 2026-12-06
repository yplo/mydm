// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Saved sign-ins: one file of named profiles, each a server address and the token to send.
//!
//! The file lives in the user's own profile (`%APPDATA%\MyDM\mydmctl.json` on Windows,
//! `$XDG_CONFIG_HOME/mydm/mydmctl.json` or `~/.config/mydm/mydmctl.json` elsewhere;
//! `MYDMCTL_CONFIG` overrides it) and is written owner-only on Unix, because it holds bearer
//! tokens. A token never goes on the command line, where other users could read it from the
//! process list.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

pub const DEFAULT_PROFILE: &str = "default";

#[derive(Serialize, Deserialize, Default, Debug)]
pub struct Config {
    /// Profile used when `--profile` and `MYDMCTL_PROFILE` are not given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current: Option<String>,
    #[serde(default)]
    pub profiles: BTreeMap<String, Profile>,
}

#[derive(Serialize, Deserialize, Default, Debug, Clone)]
pub struct Profile {
    pub server: String,
    /// Bearer token: an API token (`mdmapi_…`), a console session from `mydmctl login`
    /// (`mdmses_…`) or a bootstrap admin token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    /// Who signed in (shown by `mydmctl profiles`; never used for authorisation).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// When a console session ends (RFC 3339), if the server said.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    /// Extra root certificate (PEM file) for a server whose TLS certificate the system doesn't trust.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_cert: Option<String>,
}

/// The file name.
pub const FILE: &str = "mydmctl.json";

pub fn path() -> PathBuf {
    if let Some(p) = std::env::var_os("MYDMCTL_CONFIG").filter(|p| !p.is_empty()) {
        return PathBuf::from(p);
    }
    dir().join(FILE)
}

/// The folder of the default file: `%APPDATA%\MyDM`, `$XDG_CONFIG_HOME/mydm` or `~/.config/mydm`.
fn dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(a) = std::env::var_os("APPDATA").filter(|p| !p.is_empty()) {
            return PathBuf::from(a).join("MyDM");
        }
    }
    if let Some(x) = std::env::var_os("XDG_CONFIG_HOME").filter(|p| !p.is_empty()) {
        return PathBuf::from(x).join("mydm");
    }
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    home.join(".config").join("mydm")
}

impl Config {
    pub fn load() -> Result<Config> {
        let p = path();
        match std::fs::read(&p) {
            Ok(b) => serde_json::from_slice(&b).with_context(|| format!("reading {}", p.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Config::default()),
            Err(e) => Err(e).with_context(|| format!("reading {}", p.display())),
        }
    }

    pub fn save(&self) -> Result<()> {
        let p = path();
        if let Some(dir) = p.parent() {
            std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        }
        let body = serde_json::to_vec_pretty(self)?;
        // Write a sibling file first and rename it, so a crash never leaves half a file.
        let tmp = p.with_extension("json.tmp");
        write_private(&tmp, &body).with_context(|| format!("writing {}", tmp.display()))?;
        std::fs::rename(&tmp, &p).with_context(|| format!("writing {}", p.display()))?;
        Ok(())
    }
}

#[cfg(unix)]
fn write_private(p: &std::path::Path, body: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(p)?;
    f.write_all(body)
}

#[cfg(not(unix))]
fn write_private(p: &std::path::Path, body: &[u8]) -> std::io::Result<()> {
    // %APPDATA% is readable only by its owner (and administrators) by default.
    std::fs::write(p, body)
}
