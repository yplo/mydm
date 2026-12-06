// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! User settings sync, end-to-end encrypted (docs/design/user-settings-sync.md; contract
//! docs/contracts/v1.md §36): the vault format and its encryption ([`crypto`]), the item a
//! provider syncs ([`ItemPlain`]), the three-way merge ([`merge`]) and the wire types of
//! `/device/v1/user-sync` ([`wire`]).
//!
//! Shared by the person's own `mydm-sync` (which encrypts and merges), the agent (which only
//! relays ciphertext) and the server (which stores ciphertext, checks sizes and never decrypts).

pub mod app_def;
pub mod crypto;
pub mod merge;
pub mod wire;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Format name of the vault, its AAD strings and the item layout.
pub const FORMAT: &str = "user_sync@1";

/// The most previous values an item keeps for undo.
pub const MAX_HISTORY: usize = 3;

/// A value replaced by a merge or a change, kept for undo.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HistoryEntry {
    pub value: Value,
    pub modified_at: String,
    pub device: String,
}

/// What an item holds once opened. Everything here is inside the ciphertext.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ItemPlain {
    /// Provider name with its major, e.g. `git.credentials@1`.
    pub provider: String,
    /// The provider's natural key (host and user name, a bookmark GUID, a preference name).
    pub key: String,
    /// The value every platform shares.
    #[serde(default)]
    pub value: Value,
    /// Values one platform keeps for itself (paths outside the profile, OS-only fonts…):
    /// `{"windows": …, "linux": …}`. A device reads and writes only its own entry.
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    pub value_by_platform: Map<String, Value>,
    /// Where the item applies: empty = everywhere, else platform names (`windows`, `linux`,
    /// `android`, or narrower such as `windows11:24h2`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub platforms: Vec<String>,
    /// RFC 3339 UTC time of the change, from the writing device (clamped by the reader).
    pub modified_at: String,
    /// Which device wrote it (its MyDM device ID).
    pub device: String,
    #[serde(default)]
    pub deleted: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub history: Vec<HistoryEntry>,
}

impl ItemPlain {
    /// True when the item applies on `platform` (exact name, or a prefix before `:`).
    pub fn applies_to(&self, platform: &str) -> bool {
        self.platforms.is_empty()
            || self.platforms.iter().any(|p| {
                p == platform
                    || p.split(':').next() == Some(platform)
                    || platform.split(':').next() == Some(p)
            })
    }

    /// Adds a replaced value to the history, newest first, keeping at most [`MAX_HISTORY`].
    pub fn push_history(&mut self, h: HistoryEntry) {
        if self.history.first().is_some_and(|f| f.value == h.value) {
            return;
        }
        self.history.insert(0, h);
        self.history.truncate(MAX_HISTORY);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn platforms_match_by_name_or_family() {
        let mut i = ItemPlain {
            provider: "windows.shell_layout@1".into(),
            key: "start".into(),
            value: Value::Null,
            value_by_platform: Map::new(),
            platforms: vec!["windows11:24h2".into()],
            modified_at: "2026-12-05T00:00:00Z".into(),
            device: "d".into(),
            deleted: false,
            history: vec![],
        };
        assert!(i.applies_to("windows11:24h2"));
        assert!(i.applies_to("windows11"));
        assert!(!i.applies_to("linux"));
        i.platforms.clear();
        assert!(i.applies_to("android"));
    }
}
