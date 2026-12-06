// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Remembering the opened sync key on this device (docs/design/user-settings-sync.md,
//! "Remembering the key on a device"), so the person types their sync password once per device.
//!
//! - Windows: a generic credential `MyDM/user-sync/<user id>` in Credential Manager, protected by
//!   DPAPI under the person's own logon, persistence `LOCAL_MACHINE` (never roamed).
//! - Linux: the Secret Service's default collection through `secret-tool` (libsecret), attribute
//!   `mydm-user-sync` = the user id. Without it, a file only the person can read, and only when
//!   the policy's `remember_key` is `allowed` and the person asked for it.
//!
//! The policy's `remember_key: never` keeps the key in memory only.

use anyhow::{bail, Context, Result};
use mdm_core::user_sync::crypto::{Remembered, Unlocked};
use uuid::Uuid;
use zeroize::Zeroizing;

/// Where a key may be kept, from the policy's `remember_key`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Allow {
    /// The OS store, or a private file when there is none and the person asks for it.
    Allowed,
    /// The OS store only.
    OsStoreOnly,
    Never,
}

impl Allow {
    pub fn from_setting(v: &serde_json::Value) -> Allow {
        match v["remember_key"].as_str() {
            Some("never") => Allow::Never,
            Some("secret_service_only") => Allow::OsStoreOnly,
            _ => Allow::Allowed,
        }
    }
}

fn target(user: Uuid) -> String {
    format!("MyDM/user-sync/{user}")
}

/// Keeps the key; returns where.
pub fn remember(user: Uuid, u: &Unlocked, allow: Allow, file_ok: bool) -> Result<&'static str> {
    if allow == Allow::Never {
        bail!("your organisation doesn't allow keeping the sync key on this device");
    }
    let blob = Zeroizing::new(serde_json::to_vec(&u.to_remembered())?);
    if os::store(&target(user), user, &blob).is_ok() {
        return Ok(os::NAME);
    }
    if allow == Allow::Allowed && file_ok {
        let dir = crate::store::dir(user).context("no profile folder")?;
        crate::store::write_private(&dir.join("key.json"), &blob)?;
        return Ok("a file only you can read");
    }
    bail!("there is no credential store to keep the key in")
}

/// The kept key, if any.
pub fn recall(user: Uuid) -> Option<Unlocked> {
    let blob = os::load(&target(user), user).or_else(|| {
        let dir = crate::store::dir(user)?;
        std::fs::read(dir.join("key.json")).ok().map(Zeroizing::new)
    })?;
    let r: Remembered = serde_json::from_slice(&blob).ok()?;
    Unlocked::from_remembered(&r).ok()
}

/// Forget the key on this device (the tray's "Forget on this device", unlink, unenroll).
pub fn forget(user: Uuid) {
    os::delete(&target(user), user);
    if let Some(dir) = crate::store::dir(user) {
        let _ = std::fs::remove_file(dir.join("key.json"));
    }
}

#[cfg(windows)]
mod os {
    use anyhow::{bail, Result};
    use uuid::Uuid;
    use windows_sys::Win32::Security::Credentials::{
        CredDeleteW, CredFree, CredReadW, CredWriteW, CREDENTIALW, CRED_PERSIST_LOCAL_MACHINE,
        CRED_TYPE_GENERIC,
    };
    use zeroize::Zeroizing;

    pub const NAME: &str = "Windows Credential Manager";

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    pub fn store(target: &str, _user: Uuid, blob: &[u8]) -> Result<()> {
        let mut t = wide(target);
        let mut name = wide("MyDM settings sync");
        let mut c: CREDENTIALW = unsafe { std::mem::zeroed() };
        c.Type = CRED_TYPE_GENERIC;
        c.TargetName = t.as_mut_ptr();
        c.UserName = name.as_mut_ptr();
        c.CredentialBlobSize = blob.len() as u32;
        c.CredentialBlob = blob.as_ptr() as *mut u8;
        c.Persist = CRED_PERSIST_LOCAL_MACHINE;
        if unsafe { CredWriteW(&c, 0) } == 0 {
            bail!("CredWrite failed: {}", std::io::Error::last_os_error());
        }
        Ok(())
    }

    pub fn load(target: &str, _user: Uuid) -> Option<Zeroizing<Vec<u8>>> {
        let t = wide(target);
        let mut p: *mut CREDENTIALW = std::ptr::null_mut();
        if unsafe { CredReadW(t.as_ptr(), CRED_TYPE_GENERIC, 0, &mut p) } == 0 || p.is_null() {
            return None;
        }
        let out = unsafe {
            let c = &*p;
            Zeroizing::new(
                std::slice::from_raw_parts(c.CredentialBlob, c.CredentialBlobSize as usize)
                    .to_vec(),
            )
        };
        unsafe { CredFree(p as _) };
        Some(out)
    }

    pub fn delete(target: &str, _user: Uuid) {
        let t = wide(target);
        unsafe { CredDeleteW(t.as_ptr(), CRED_TYPE_GENERIC, 0) };
    }
}

#[cfg(not(windows))]
mod os {
    use anyhow::{bail, Result};
    use std::io::Write;
    use std::process::{Command, Stdio};
    use uuid::Uuid;
    use zeroize::Zeroizing;

    pub const NAME: &str = "your keyring";

    pub fn store(target: &str, user: Uuid, blob: &[u8]) -> Result<()> {
        let mut c = Command::new("secret-tool")
            .args([
                "store",
                "--label",
                target,
                "mydm-user-sync",
                &user.to_string(),
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        c.stdin.take().expect("piped").write_all(blob)?;
        if !c.wait()?.success() {
            bail!("secret-tool store failed");
        }
        Ok(())
    }

    pub fn load(_target: &str, user: Uuid) -> Option<Zeroizing<Vec<u8>>> {
        let o = Command::new("secret-tool")
            .args(["lookup", "mydm-user-sync", &user.to_string()])
            .stderr(Stdio::null())
            .output()
            .ok()?;
        (o.status.success() && !o.stdout.is_empty()).then(|| Zeroizing::new(o.stdout))
    }

    pub fn delete(_target: &str, user: Uuid) {
        let _ = Command::new("secret-tool")
            .args(["clear", "mydm-user-sync", &user.to_string()])
            .stderr(Stdio::null())
            .status();
    }
}
