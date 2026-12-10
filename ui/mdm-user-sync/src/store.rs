// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The device's local settings sync state, per device user (docs/design/user-settings-sync.md,
//! "Conflicts and merging"): the vault it belongs to, the pull cursor, and for every item the
//! **base** (the item as last synced, kept as the server's own ciphertext so nothing is stored
//! here in plain form), the conflicts waiting for the person, and the values of providers whose
//! only local copy is the sync store (git logins, environment tokens), sealed under the data key.
//!
//! Folder: `%LOCALAPPDATA%\MyDM\sync\<user id>` on Windows, `$XDG_STATE_HOME/mydm/sync/<user id>`
//! (default `~/.local/state`) on Linux, readable only by the person.

use anyhow::{Context, Result};
use mdm_core::user_sync::crypto::{Owner, Unlocked};
use mdm_core::user_sync::ItemPlain;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// The base of one item: the version and ciphertext last synced.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Base {
    pub version: i64,
    pub sealed: String,
}

/// A conflict the person must decide (both sides' versions; values stay sealed).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pending {
    /// The server's version that conflicted.
    pub theirs_version: i64,
    pub theirs_sealed: String,
    /// JSON pointers of the fields both sides changed.
    pub paths: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct State {
    /// Which vault this state belongs to; another one (after a reset) starts over.
    #[serde(default)]
    pub vault_id: Option<String>,
    #[serde(default)]
    pub header_version: i64,
    /// The last pull's cursor.
    #[serde(default)]
    pub cursor: i64,
    #[serde(default)]
    pub bases: BTreeMap<String, Base>,
    #[serde(default)]
    pub conflicts: BTreeMap<String, Pending>,
    /// Server versions not written yet because their app was running (applied in a later round).
    #[serde(default)]
    pub waiting: BTreeMap<String, Base>,
    /// Vault-backed provider values (`provider -> key -> value`), sealed as one item.
    #[serde(default)]
    pub local_sealed: Option<String>,
    /// When the last round finished (RFC 3339).
    #[serde(default)]
    pub last_sync: Option<String>,
    /// Bytes stored on the server and the limit, from the last answer.
    #[serde(default)]
    pub used: i64,
    #[serde(default)]
    pub limit: i64,
}

/// The state folder for a device user.
pub fn dir(user: uuid::Uuid) -> Option<PathBuf> {
    Some(root()?.join(user.to_string()))
}

/// The sync folder of this OS account (`%LOCALAPPDATA%\MyDM\sync`, `~/.local/state/mydm/sync`).
pub fn root() -> Option<PathBuf> {
    if cfg!(windows) {
        std::env::var_os("LOCALAPPDATA").map(|d| PathBuf::from(d).join("MyDM").join("sync"))
    } else {
        std::env::var_os("XDG_STATE_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/state")))
            .map(|d| d.join("mydm").join("sync"))
    }
}

/// The device user this OS account last synced as, so the git helper and `env` work while the
/// agent can't be reached (`<sync folder>/current.json`).
pub fn save_current(tenant: uuid::Uuid, user: uuid::Uuid) -> Result<()> {
    let d = dir(user).context("no profile folder")?;
    let root = d.parent().context("no profile folder")?;
    write_private(
        &root.join("current.json"),
        serde_json::json!({"tenant": tenant, "user": user})
            .to_string()
            .as_bytes(),
    )
}

/// `(tenant, user)` saved by [`save_current`].
pub fn load_current() -> Option<(uuid::Uuid, uuid::Uuid)> {
    let d = dir(uuid::Uuid::nil())?;
    let v: Value =
        serde_json::from_slice(&std::fs::read(d.parent()?.join("current.json")).ok()?).ok()?;
    Some((
        v["tenant"].as_str()?.parse().ok()?,
        v["user"].as_str()?.parse().ok()?,
    ))
}

/// Writes a file only the person can read, replacing it in one step.
pub fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d).with_context(|| format!("creating {}", d.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700));
        }
    }
    let tmp = path.with_extension("tmp");
    {
        #[cfg(unix)]
        let mut f = {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp)?
        };
        #[cfg(not(unix))]
        let mut f = std::fs::File::create(&tmp)?;
        std::io::Write::write_all(&mut f, data)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path).with_context(|| format!("writing {}", path.display()))
}

/// Holds the state folder for one change: a round, or an edit of the vault-backed values, so
/// the tray's watcher and a `mydm-sync` command never write over each other's state. Released
/// when the returned file is dropped.
pub fn lock(dir: &Path) -> Result<std::fs::File> {
    // A new device has no state folder yet: its first round makes it.
    std::fs::create_dir_all(dir).context("making the state folder")?;
    let f = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join("state.lock"))
        .context("opening the state lock")?;
    f.lock().context("waiting for the state lock")?;
    Ok(f)
}

impl State {
    pub fn load(dir: &Path) -> State {
        std::fs::read(dir.join("state.json"))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, dir: &Path) -> Result<()> {
        write_private(&dir.join("state.json"), &serde_json::to_vec(self)?)
    }

    /// Starts over for another vault (after a reset or on a new device).
    pub fn reset_for(&mut self, vault_id: &str) {
        *self = State {
            vault_id: Some(vault_id.to_string()),
            ..State::default()
        };
    }

    /// The vault-backed provider values.
    pub fn local(
        &self,
        u: &Unlocked,
        o: Owner,
    ) -> Result<BTreeMap<String, BTreeMap<String, Value>>> {
        let Some(s) = &self.local_sealed else {
            return Ok(BTreeMap::new());
        };
        let id = local_id(u);
        let item = u.open_item(o, &id, 0, s)?;
        Ok(serde_json::from_value(item.value).unwrap_or_default())
    }

    pub fn set_local(
        &mut self,
        u: &Unlocked,
        o: Owner,
        values: &BTreeMap<String, BTreeMap<String, Value>>,
    ) -> Result<()> {
        let item = ItemPlain {
            provider: "mydm.local@1".into(),
            key: "values".into(),
            value: serde_json::to_value(values)?,
            value_by_platform: Default::default(),
            platforms: vec![],
            modified_at: chrono::Utc::now().to_rfc3339(),
            device: String::new(),
            deleted: false,
            history: vec![],
        };
        let id = local_id(u);
        self.local_sealed = Some(u.seal_item(&mut rand::rngs::OsRng, o, &id, 0, &item));
        Ok(())
    }
}

/// The ID the local values are sealed under (never sent to the server).
fn local_id(u: &Unlocked) -> String {
    u.item_id("mydm.local@1", "values")
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_lock_makes_a_new_device_state_folder() {
        let t = std::env::temp_dir().join(format!("mydm-lock-{}", uuid::Uuid::new_v4()));
        let dir = t.join("tenant").join("user");
        let f = super::lock(&dir).unwrap();
        drop(f);
        assert!(dir.join("state.lock").is_file());
        std::fs::remove_dir_all(&t).unwrap();
    }
}
