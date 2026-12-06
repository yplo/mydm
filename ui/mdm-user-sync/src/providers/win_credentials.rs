// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `windows.credentials@1`: entries of Windows Credential Manager, through Windows' own API as
//! the signed-in person, never by copying the DPAPI-protected vault files
//! (docs/design/user-settings-sync.md, "Windows Credential Manager").
//!
//! Synced: generic credentials and visible-password Windows credentials whose target matches the
//! policy's `windows_credential_targets` or that the person picked (`mydm-sync credentials pick`).
//! Never: certificate credentials, Windows-only domain passwords (Windows doesn't hand those to
//! programs), MyDM's own and git's entries, and Microsoft account, Office, Teams, OneDrive, Xbox
//! and Azure AD sign-in tokens, whatever a pattern says. Item key `<type>|<target>` (`generic` or
//! `visible`); value `{user, secret (base64 of the stored bytes), comment}`. The secret is asked
//! about in a conflict. Written with `CRED_PERSIST_LOCAL_MACHINE`.

use super::apps::glob;
use super::{Context, Entry, Provider};
use anyhow::{bail, Context as _, Result};
use mdm_core::user_sync::merge::Rule;
use mdm_core::user_sync::ItemPlain;
use serde_json::{json, Value};

pub const NAME: &str = "windows.credentials@1";
/// Targets the person picked, kept in the sync store on this device.
pub const CHOSEN: &str = "windows.credentials@1#chosen";

/// Targets that never sync (case ignored).
const NEVER: [&str; 17] = [
    "MyDM/*",
    "git:*",
    "gh:*",
    "MicrosoftAccount:*",
    "MicrosoftOffice*",
    "msteams*",
    "OneDrive Cached Credential*",
    "virtualapp/didlogical",
    "WindowsLive:*",
    "SSO_POP_*",
    "XboxLive*",
    "Xbl*",
    "AzureAD*",
    "*:target=WindowsLive*",
    "*:target=MicrosoftAccount*",
    "*:target=MicrosoftOffice*",
    "*:target=msteams*",
];

/// What a credential is, as the item key names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Generic,
    Visible,
}

impl Kind {
    pub fn id(self) -> &'static str {
        match self {
            Kind::Generic => "generic",
            Kind::Visible => "visible",
        }
    }
    pub fn parse(s: &str) -> Option<Kind> {
        match s {
            "generic" => Some(Kind::Generic),
            "visible" => Some(Kind::Visible),
            _ => None,
        }
    }
}

/// Whether a target may ever sync.
pub fn never(target: &str) -> bool {
    let t = target.to_ascii_lowercase();
    NEVER.iter().any(|p| glob(&p.to_ascii_lowercase(), &t))
}

/// Whether a target syncs under the patterns and the person's picks.
pub fn wanted(patterns: &[String], chosen: &[String], target: &str) -> bool {
    !target.is_empty()
        && target.len() <= 512
        && !target.contains(['\0', '\n', '\r'])
        && !never(target)
        && (chosen.iter().any(|c| c == target)
            || patterns
                .iter()
                .any(|p| glob(&p.to_ascii_lowercase(), &target.to_ascii_lowercase())))
}

/// One credential as Windows holds it.
#[derive(Debug, Clone, PartialEq)]
pub struct Cred {
    pub kind: Kind,
    pub target: String,
    pub user: String,
    pub secret: Vec<u8>,
    pub comment: String,
}

pub struct WinCredentials {
    patterns: Vec<String>,
}

impl WinCredentials {
    pub fn from_setting(setting: &Value) -> WinCredentials {
        WinCredentials {
            patterns: setting["windows_credential_targets"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|x| x.as_str().map(str::to_string))
                .filter(|s| !s.is_empty() && s.len() <= 300)
                .collect(),
        }
    }

    fn chosen(cx: &Context) -> Vec<String> {
        cx.local
            .get(CHOSEN)
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default()
    }
}

fn to_value(c: &Cred) -> Value {
    use base64::Engine;
    json!({
        "user": c.user,
        "secret": base64::engine::general_purpose::STANDARD.encode(&c.secret),
        "comment": c.comment,
    })
}

fn from_item(key: &str, v: &Value) -> Result<Cred> {
    use base64::Engine;
    let (k, target) = key.split_once('|').context("bad credential key")?;
    let kind = Kind::parse(k).context("unknown credential type")?;
    let secret = base64::engine::general_purpose::STANDARD
        .decode(v["secret"].as_str().unwrap_or_default())
        .context("bad secret")?;
    if secret.len() > 2560 {
        bail!("secret too large for Credential Manager");
    }
    Ok(Cred {
        kind,
        target: target.to_string(),
        user: v["user"]
            .as_str()
            .unwrap_or_default()
            .chars()
            .take(512)
            .collect(),
        secret,
        comment: v["comment"]
            .as_str()
            .unwrap_or_default()
            .chars()
            .take(256)
            .collect(),
    })
}

impl Provider for WinCredentials {
    fn name(&self) -> &'static str {
        NAME
    }

    fn rule(&self, path: &str) -> Rule {
        if path.is_empty() || path == "/secret" {
            Rule::Ask
        } else {
            Rule::NewerWins
        }
    }

    fn read(&self, cx: &mut Context) -> Result<Vec<Entry>> {
        let chosen = Self::chosen(cx);
        Ok(os::list()?
            .into_iter()
            .filter(|c| wanted(&self.patterns, &chosen, &c.target))
            .map(|c| Entry::new(format!("{}|{}", c.kind.id(), c.target), to_value(&c)))
            .collect())
    }

    fn write(&self, cx: &mut Context, item: &ItemPlain) -> Result<()> {
        let c = from_item(&item.key, &item.value)?;
        if never(&c.target) {
            bail!("{} never syncs", c.target);
        }
        // An entry another device synced is wanted here too (the person picked it there).
        cx.local
            .entry(CHOSEN.to_string())
            .or_default()
            .insert(c.target.clone(), Value::Bool(true));
        if os::list()?.iter().any(|x| x == &c) {
            return Ok(());
        }
        os::write(&c)
    }

    fn delete(&self, cx: &mut Context, key: &str) -> Result<()> {
        let Some((k, target)) = key.split_once('|') else {
            return Ok(());
        };
        let Some(kind) = Kind::parse(k) else {
            return Ok(());
        };
        if never(target) || !wanted(&self.patterns, &Self::chosen(cx), target) {
            return Ok(());
        }
        if let Some(m) = cx.local.get_mut(CHOSEN) {
            m.remove(target);
        }
        os::delete(kind, target)
    }
}

/// Targets on this PC that could sync and whether each does (for `mydm-sync credentials`):
/// target, user name, synced. Never a secret.
pub fn overview(setting: &Value, chosen: &[String]) -> Result<Vec<(String, String, bool)>> {
    let p = WinCredentials::from_setting(setting);
    Ok(os::list()?
        .into_iter()
        .filter(|c| !never(&c.target))
        .map(|c| {
            let on = wanted(&p.patterns, chosen, &c.target);
            (c.target, c.user, on)
        })
        .collect())
}

#[cfg(windows)]
mod os {
    use super::{Cred, Kind};
    use anyhow::{bail, Result};
    use windows_sys::Win32::Security::Credentials::*;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    unsafe fn text(p: *const u16) -> String {
        if p.is_null() {
            return String::new();
        }
        let mut n = 0;
        while *p.add(n) != 0 {
            n += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(p, n))
    }

    pub fn list() -> Result<Vec<Cred>> {
        let mut count = 0u32;
        let mut creds: *mut *mut CREDENTIALW = std::ptr::null_mut();
        let mut out = vec![];
        unsafe {
            if CredEnumerateW(std::ptr::null(), 0, &mut count, &mut creds) == 0 {
                // ERROR_NOT_FOUND: no credentials at all.
                return Ok(out);
            }
            for i in 0..count as usize {
                let c = &**creds.add(i);
                let kind = match c.Type {
                    CRED_TYPE_GENERIC => Kind::Generic,
                    CRED_TYPE_DOMAIN_VISIBLE_PASSWORD => Kind::Visible,
                    _ => continue,
                };
                let secret = if c.CredentialBlob.is_null() {
                    vec![]
                } else {
                    std::slice::from_raw_parts(c.CredentialBlob, c.CredentialBlobSize as usize)
                        .to_vec()
                };
                out.push(Cred {
                    kind,
                    target: text(c.TargetName),
                    user: text(c.UserName),
                    secret,
                    comment: text(c.Comment),
                });
            }
            CredFree(creds as *const _);
        }
        Ok(out)
    }

    pub fn write(c: &Cred) -> Result<()> {
        let target = wide(&c.target);
        let user = wide(&c.user);
        let comment = wide(&c.comment);
        let mut blob = c.secret.clone();
        let mut cred: CREDENTIALW = unsafe { std::mem::zeroed() };
        cred.Type = match c.kind {
            Kind::Generic => CRED_TYPE_GENERIC,
            Kind::Visible => CRED_TYPE_DOMAIN_VISIBLE_PASSWORD,
        };
        cred.TargetName = target.as_ptr() as *mut u16;
        cred.UserName = user.as_ptr() as *mut u16;
        if !c.comment.is_empty() {
            cred.Comment = comment.as_ptr() as *mut u16;
        }
        cred.CredentialBlobSize = blob.len() as u32;
        cred.CredentialBlob = blob.as_mut_ptr();
        cred.Persist = CRED_PERSIST_LOCAL_MACHINE;
        let ok = unsafe { CredWriteW(&cred, 0) };
        // Don't leave the secret in this copy longer than needed.
        blob.iter_mut().for_each(|b| *b = 0);
        if ok == 0 {
            bail!(
                "Windows refused to save the credential: {}",
                std::io::Error::last_os_error()
            );
        }
        Ok(())
    }

    pub fn delete(kind: Kind, target: &str) -> Result<()> {
        let t = wide(target);
        let ty = match kind {
            Kind::Generic => CRED_TYPE_GENERIC,
            Kind::Visible => CRED_TYPE_DOMAIN_VISIBLE_PASSWORD,
        };
        unsafe {
            CredDeleteW(t.as_ptr(), ty, 0);
        }
        Ok(())
    }
}

#[cfg(not(windows))]
mod os {
    use super::{Cred, Kind};
    use anyhow::Result;

    pub fn list() -> Result<Vec<Cred>> {
        Ok(vec![])
    }
    pub fn write(_c: &Cred) -> Result<()> {
        Ok(())
    }
    pub fn delete(_kind: Kind, _target: &str) -> Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_ins_never_sync() {
        let p = vec!["*".to_string()];
        for t in [
            "MicrosoftAccount:user=a@b.c",
            "LegacyGeneric:target=WindowsLive:(token):name=a",
            "git:https://github.com",
            "MyDM/agent",
            "OneDrive Cached Credential Business - x",
            "XboxLive",
        ] {
            assert!(!wanted(&p, &[], t), "{t}");
        }
        assert!(wanted(&p, &[], "TERMSRV/build-01"));
        assert!(wanted(&[], &["MyApp/token".into()], "MyApp/token"));
        assert!(!wanted(&[], &[], "MyApp/token"));
        assert!(wanted(&["myapp/*".into()], &[], "MyApp/token"));
    }

    #[test]
    fn items_round_trip() {
        let c = Cred {
            kind: Kind::Generic,
            target: "MyApp/token".into(),
            user: "alice".into(),
            secret: vec![1, 2, 3, 0, 255],
            comment: "x".into(),
        };
        let v = to_value(&c);
        assert_eq!(from_item("generic|MyApp/token", &v).unwrap(), c);
        assert!(from_item("certificate|x", &v).is_err());
    }

    /// Writes, reads back and deletes a test entry in this person's Credential Manager.
    #[test]
    #[cfg(windows)]
    #[ignore]
    fn credential_manager_round_trip() {
        let c = Cred {
            kind: Kind::Generic,
            target: "MyDMTest/user-sync".into(),
            user: "tester".into(),
            secret: b"not-a-real-secret".to_vec(),
            comment: String::new(),
        };
        os::write(&c).unwrap();
        assert!(os::list().unwrap().contains(&c));
        os::delete(Kind::Generic, &c.target).unwrap();
        assert!(!os::list().unwrap().iter().any(|x| x.target == c.target));
    }
}
