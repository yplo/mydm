// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! App definitions `user_sync_app@1` and their guard rails (docs/design/user-settings-sync.md,
//! "Adding apps: definitions uploaded by admins"; JSON Schema `schema/user-sync/app.schema.json`).
//!
//! A definition says where an app keeps its settings and which of them sync. Built-in definitions
//! (`schema/user-sync/apps/`) and admin-uploaded ones use the same format and pass the same
//! [`check`], on the server at upload and publish and again on the device before use, whatever
//! the policy signature: a definition can only reach the person's own profile, never programs,
//! scripts or other providers' files, and anything that looks like a secret must be declared one.

use serde::{Deserialize, Serialize};

pub const APP_FORMAT: &str = "user_sync_app@1";
/// Largest file a definition may sync.
pub const MAX_FILE_BYTES: u64 = 1024 * 1024;

/// Secret decoders a definition may name: each is code in `mydm-sync`, reviewed like any other.
pub const DECODERS: &[&str] = &[
    "none",
    "winscp_obfuscated",
    "dbeaver_default_key",
    "dpapi_user",
];
/// Store kinds and merge rules the clients know. A client that doesn't know a kind refuses the
/// whole definition (an older `mydm-sync` skips it), so new kinds are additive.
pub const STORE_KINDS: &[&str] = &[
    "registry",
    "ini",
    "json",
    "jsonc",
    "xml",
    "plain",
    "folder",
    "yaml",
    "xml_elements",
    "dconf",
];
pub const MERGE_RULES: &[&str] = &[
    "per_key",
    "json_merge",
    "xml_element",
    "text_lines",
    "whole_file",
    "set",
];
pub const PLATFORMS: &[&str] = &["windows", "linux"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppDef {
    pub format: String,
    /// `[a-z0-9-]{1,48}`.
    pub id: String,
    pub name: String,
    /// What it syncs, in plain words (shown to admins and in the person's window).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Only goes up; a device keeps the highest it has seen.
    pub version: u32,
    pub platforms: Vec<String>,
    /// Used only when the policy's `apps` names it (keys and tokens of command-line tools).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub opt_in: bool,
    /// How to tell the app is there and running.
    #[serde(default)]
    pub detect: Detect,
    pub stores: Vec<Store>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Detect {
    /// Process names (without `.exe`) that mean the app is running.
    #[serde(default)]
    pub processes: Vec<String>,
    /// Any of these existing means the app is installed (registry keys or paths with placeholders).
    #[serde(default)]
    pub installed_if: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Secret {
    /// Key, entry or element path of the secret value.
    pub key: String,
    pub decoder: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Store {
    /// One of [`STORE_KINDS`].
    pub kind: String,
    /// The platform this store is for.
    pub platform: String,
    /// Registry key (`HKCU\…`) or path with a placeholder (`${APPDATA}/…`, `${HOME}/…`).
    pub location: String,
    /// For `folder`: file name pattern (`*.flt`); required.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pattern: Option<String>,
    /// Keys, sections (`Section/Key`, `Section/*`), JSON pointers or element names that sync.
    pub allow: Vec<String>,
    /// Always excluded; wins over `allow`.
    #[serde(default)]
    pub deny: Vec<String>,
    /// Values holding paths (rewritten with placeholders).
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default)]
    pub secrets: Vec<Secret>,
    /// One of [`MERGE_RULES`].
    pub merge: String,
    /// Write only while the app isn't running.
    #[serde(default)]
    pub apply_when_closed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_file_bytes: Option<u64>,
}

/// Why a definition was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DefError {
    #[error("unsupported format `{0}`")]
    Format(String),
    #[error("{0}")]
    Invalid(String),
    #[error("store {0}: location `{1}` is outside the person's own profile or not allowed")]
    Location(usize, String),
    #[error("store {0}: `{1}` looks like a secret but isn't declared as one")]
    UndeclaredSecret(usize, String),
    #[error("store {0}: unknown {1} `{2}`")]
    Unknown(usize, &'static str, String),
}

/// Registry roots and subkeys a definition may never name (lowercase, `\`).
const REG_DENY: &[&str] = &[
    r"hkcu\software\policies",
    r"hkcu\software\microsoft\windows\currentversion\run",
    r"hkcu\software\microsoft\windows\currentversion\runonce",
    r"hkcu\software\microsoft\windows\currentversion\explorer\shell folders",
    r"hkcu\software\microsoft\windows\currentversion\explorer\user shell folders",
    r"hkcu\software\microsoft\windows\currentversion\explorer\fileexts",
    r"hkcu\software\classes",
    r"hkcu\environment",
    r"hkcu\software\microsoft\windows nt\currentversion\winlogon",
    r"hkcu\software\microsoft\windows\currentversion\policies",
    r"hkcu\software\mydm",
];

/// dconf folders a definition may never name: lock-down and proxy settings, the wallpaper (the
/// pictures provider), and custom keyboard shortcuts (they start commands).
const DCONF_DENY: &[&str] = &[
    "/org/gnome/desktop/lockdown/",
    "/org/gnome/system/proxy/",
    "/system/",
    "/org/gnome/desktop/background/",
    "/org/gnome/desktop/screensaver/",
    "/org/gnome/settings-daemon/plugins/media-keys/custom-keybindings/",
    "/ca/desrt/dconf-editor/",
];

/// Folders under the profile a definition may use (placeholders).
const PATH_ROOTS: &[&str] = &[
    "${APPDATA}/",
    "${LOCALAPPDATA}/",
    "${DOCUMENTS}/",
    "${CONFIG}/",
    "${DATA}/",
    "${HOME}/.",
];

/// Places owned by code providers or too sensitive for any definition (lowercase, `/`).
const PATH_DENY: &[&str] = &[
    "/mozilla/",
    "/.mozilla/",
    "/microsoft/edge/",
    "/google/chrome/",
    "/chromium/",
    "/bravesoftware/",
    "/.ssh/id_",
    "/.ssh/authorized_keys",
    "/.gnupg/",
    "/microsoft/credentials",
    "/microsoft/vault",
    "/microsoft/protect",
    "/microsoft/crypto",
    "/microsoft/systemcertificates",
    "/keyrings/",
    "/kwalletd/",
    "/mydm/",
    "/.kdbx",
    ".kdbx",
    ".keyx",
    "/packages/microsoft.windows.startmenuexperiencehost",
    "/autostart/",
    "/startup/",
    "/start menu/",
    "/systemd/",
    "/.bashrc",
    "/.profile",
    "/.zshrc",
    "/environment.d/",
    "/.local/bin/",
    "/plugins/",
    "/extensions/",
];

/// File extensions that are programs or scripts.
const EXEC_EXT: &[&str] = &[
    ".exe", ".dll", ".so", ".dylib", ".sys", ".com", ".scr", ".msi", ".ps1", ".psm1", ".bat",
    ".cmd", ".vbs", ".js", ".jar", ".py", ".sh", ".lnk", ".desktop", ".service", ".url",
];

const SECRET_WORDS: &[&str] = &[
    "password",
    "passwd",
    "pwd",
    "token",
    "secret",
    "apikey",
    "api_key",
    "credential",
    "privatekey",
    "private_key",
];

/// `*` matches any run of characters; case is ignored.
fn glob(pattern: &str, s: &str) -> bool {
    fn go(p: &[u8], s: &[u8]) -> bool {
        match p.split_first() {
            None => s.is_empty(),
            Some((b'*', rest)) => (0..=s.len()).any(|i| go(rest, &s[i..])),
            Some((c, rest)) => s
                .split_first()
                .is_some_and(|(d, srest)| c.eq_ignore_ascii_case(d) && go(rest, srest)),
        }
    }
    go(pattern.as_bytes(), s.as_bytes())
}

fn valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 48
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn path_ok(loc: &str) -> bool {
    let l = loc.replace('\\', "/");
    if l.contains("..") || l.contains("//") || l.contains('\0') {
        return false;
    }
    if !PATH_ROOTS.iter().any(|r| l.starts_with(r)) {
        return false;
    }
    let lower = l.to_lowercase();
    if PATH_DENY.iter().any(|d| lower.contains(d)) {
        // `.ssh/config` and `.ssh/known_hosts` are the only `.ssh` files allowed.
        return false;
    }
    !EXEC_EXT.iter().any(|e| lower.ends_with(e))
}

fn registry_ok(loc: &str) -> bool {
    let l = loc.to_lowercase().replace('/', "\\");
    let l = l
        .strip_prefix("hkey_current_user")
        .map(|r| format!("hkcu{r}"))
        .unwrap_or(l);
    if !l.starts_with(r"hkcu\software\") || l.contains("..") {
        return false;
    }
    !REG_DENY
        .iter()
        .any(|d| l == *d || l.starts_with(&format!("{d}\\")))
}

fn dconf_ok(loc: &str) -> bool {
    loc.starts_with('/')
        && loc.ends_with('/')
        && loc.len() > 1
        && !loc.contains("//")
        && loc
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.'))
        && !loc.contains("..")
        && !dconf_denied(loc)
}

/// Whether a dconf folder or key path (`/org/gnome/…/key`) is in or under a denied folder. A
/// definition may name a parent of one; the client then drops the denied keys.
pub fn dconf_denied(path: &str) -> bool {
    let p = if path.ends_with('/') {
        path.to_string()
    } else {
        format!("{path}/")
    };
    DCONF_DENY.iter().any(|d| p.starts_with(d))
}

/// A name that suggests a password, token or key.
pub fn looks_secret(name: &str) -> bool {
    let n = name.to_lowercase().replace(['-', ' '], "");
    SECRET_WORDS.iter().any(|w| n.contains(w))
}

/// Checks a definition against the format and the guard rails.
pub fn check(d: &AppDef) -> Result<(), DefError> {
    if d.format != APP_FORMAT {
        return Err(DefError::Format(d.format.clone()));
    }
    if !valid_id(&d.id) {
        return Err(DefError::Invalid(format!(
            "id `{}`: use 1-48 lowercase letters, digits and dashes",
            d.id
        )));
    }
    if d.name.trim().is_empty() || d.name.len() > 100 {
        return Err(DefError::Invalid("name: 1-100 characters".into()));
    }
    if d.description.as_ref().is_some_and(|t| t.len() > 500) {
        return Err(DefError::Invalid(
            "description: at most 500 characters".into(),
        ));
    }
    if d.version == 0 {
        return Err(DefError::Invalid("version: 1 or higher".into()));
    }
    if d.platforms.is_empty() || d.platforms.iter().any(|p| !PLATFORMS.contains(&p.as_str())) {
        return Err(DefError::Invalid("platforms: windows and/or linux".into()));
    }
    if d.stores.is_empty() || d.stores.len() > 20 {
        return Err(DefError::Invalid("stores: 1-20".into()));
    }
    for (i, s) in d.stores.iter().enumerate() {
        if !STORE_KINDS.contains(&s.kind.as_str()) {
            return Err(DefError::Unknown(i, "store kind", s.kind.clone()));
        }
        if !MERGE_RULES.contains(&s.merge.as_str()) {
            return Err(DefError::Unknown(i, "merge rule", s.merge.clone()));
        }
        if !d.platforms.contains(&s.platform) {
            return Err(DefError::Invalid(format!(
                "store {i}: platform `{}` not in the definition's platforms",
                s.platform
            )));
        }
        let ok = if s.kind == "registry" {
            s.platform == "windows" && registry_ok(&s.location)
        } else if s.kind == "dconf" {
            s.platform == "linux" && dconf_ok(&s.location)
        } else {
            path_ok(&s.location)
        };
        if !ok {
            return Err(DefError::Location(i, s.location.clone()));
        }
        if s.kind == "folder" {
            let p = s.pattern.as_deref().unwrap_or("");
            let pl = p.to_lowercase();
            if p.is_empty()
                || p == "*"
                || p == "*.*"
                || p.contains('/')
                || p.contains('\\')
                || EXEC_EXT.iter().any(|e| pl.ends_with(e))
            {
                return Err(DefError::Invalid(format!(
                    "store {i}: a folder needs a file name pattern such as *.flt"
                )));
            }
        }
        if s.allow.is_empty() {
            return Err(DefError::Invalid(format!(
                "store {i}: an empty allow-list syncs nothing"
            )));
        }
        if s.max_file_bytes.is_some_and(|m| m > MAX_FILE_BYTES) {
            return Err(DefError::Invalid(format!(
                "store {i}: files are limited to {MAX_FILE_BYTES} bytes"
            )));
        }
        for sec in &s.secrets {
            if !DECODERS.contains(&sec.decoder.as_str()) {
                return Err(DefError::Unknown(i, "decoder", sec.decoder.clone()));
            }
        }
        for a in &s.allow {
            let leaf = a.rsplit(['/', '\\']).next().unwrap_or(a);
            let declared = s.secrets.iter().any(|x| x.key == *a || glob(&x.key, a));
            let denied = s.deny.iter().any(|x| x == a);
            if looks_secret(leaf) && !declared && !denied {
                return Err(DefError::UndeclaredSecret(i, a.clone()));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn winmerge() -> AppDef {
        serde_json::from_value(serde_json::json!({
            "format": "user_sync_app@1", "id": "winmerge", "name": "WinMerge", "version": 1,
            "platforms": ["windows"],
            "detect": {"processes": ["WinMergeU"], "installed_if": ["HKCU\\Software\\Thingamahoochie\\WinMerge"]},
            "stores": [
                {"kind": "registry", "platform": "windows", "location": "HKCU\\Software\\Thingamahoochie\\WinMerge\\Settings",
                 "allow": ["IgnoreBlankLines", "IgnoreCase", "TabSize"], "deny": ["BackupFolder"], "merge": "per_key",
                 "apply_when_closed": true},
                {"kind": "folder", "platform": "windows", "location": "${DOCUMENTS}/WinMerge/Filters", "pattern": "*.flt",
                 "allow": ["*.flt"], "merge": "text_lines", "max_file_bytes": 65536}
            ]
        }))
        .unwrap()
    }

    #[test]
    fn a_plain_definition_passes() {
        check(&winmerge()).unwrap();
    }

    #[test]
    fn locations_outside_the_profile_or_sensitive_are_refused() {
        for bad in [
            "HKLM\\Software\\X",
            "HKCU\\Software\\Policies\\X",
            "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
            "HKCU\\Environment",
            "HKCU\\Software\\Classes\\.txt",
        ] {
            let mut d = winmerge();
            d.stores[0].location = bad.into();
            assert!(matches!(check(&d), Err(DefError::Location(0, _))), "{bad}");
        }
        for bad in [
            "C:/Windows/System32/x.ini",
            "${HOME}/../other/x.ini",
            "${APPDATA}/Mozilla/Firefox/profiles.ini",
            "${HOME}/.ssh/id_ed25519",
            "${HOME}/.bashrc",
            "${APPDATA}/App/plugins/x.ini",
            "${APPDATA}/App/tool.exe",
            "/etc/passwd",
        ] {
            let mut d = winmerge();
            d.stores[1].location = bad.into();
            assert!(matches!(check(&d), Err(DefError::Location(1, _))), "{bad}");
        }
        let mut d = winmerge();
        d.stores[1].location = "${HOME}/.ssh/config".into();
        d.stores[1].pattern = Some("config".into());
        d.platforms = vec!["windows".into()];
        assert!(check(&d).is_ok());
    }

    #[test]
    fn secrets_must_be_declared_with_a_known_decoder() {
        let mut d = winmerge();
        d.stores[0].allow.push("Sessions/*/Password".into());
        assert!(matches!(check(&d), Err(DefError::UndeclaredSecret(0, _))));
        d.stores[0].secrets.push(Secret {
            key: "Sessions/*/Password".into(),
            decoder: "rot13".into(),
        });
        assert!(matches!(check(&d), Err(DefError::Unknown(0, "decoder", _))));
        d.stores[0].secrets[0].decoder = "winscp_obfuscated".into();
        assert!(check(&d).is_ok());
    }

    #[test]
    fn dconf_folders_stay_off_lockdown_proxy_and_commands() {
        let mut d = winmerge();
        d.platforms = vec!["linux".into()];
        d.stores.truncate(1);
        d.stores[0].kind = "dconf".into();
        d.stores[0].platform = "linux".into();
        d.stores[0].location = "/org/gnome/desktop/interface/".into();
        assert!(check(&d).is_ok());
        for bad in [
            "/org/gnome/desktop/lockdown/",
            "/org/gnome/settings-daemon/plugins/media-keys/custom-keybindings/",
            "/system/proxy/",
            "org/gnome/x/",
            "/org/../x/",
        ] {
            d.stores[0].location = bad.into();
            assert!(check(&d).is_err(), "{bad}");
        }
        assert!(dconf_denied(
            "/org/gnome/settings-daemon/plugins/media-keys/custom-keybindings"
        ));
        assert!(!dconf_denied(
            "/org/gnome/settings-daemon/plugins/media-keys/screenshot"
        ));
    }

    #[test]
    fn folders_need_a_narrow_pattern() {
        let mut d = winmerge();
        d.stores[1].pattern = Some("*".into());
        assert!(check(&d).is_err());
        d.stores[1].pattern = Some("*.ps1".into());
        assert!(check(&d).is_err());
    }
}
