// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Wire types of `/device/v1/user-sync/*` (docs/contracts/v1.md §36.4;
//! docs/design/user-settings-sync.md, "Policy, server, API and RBAC").
//!
//! The server sees only these: opaque item IDs, versions, sizes and ciphertext. Every request
//! names the OS account it is for; the agent fills that in from the local socket connection,
//! never from what the person's program asked.

use super::crypto::VaultHeader;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Limits the server enforces (defaults; each is a server setting).
pub const DEFAULT_MAX_BYTES_PER_USER: i64 = 10 * 1024 * 1024;
pub const DEFAULT_MAX_ITEM_BYTES: i64 = 256 * 1024;
pub const DEFAULT_MAX_BATCH_BYTES: i64 = 2 * 1024 * 1024;
pub const DEFAULT_MAX_ITEMS_PER_USER: i64 = 50_000;
pub const DEFAULT_TOMBSTONE_DAYS: i64 = 90;
/// Most items one pull returns.
pub const MAX_PULL: i64 = 500;

/// `POST /device/v1/user-sync/link`: links an OS account on this device to a device user, by
/// the person's MyDM user name and password or by a one-time link code from the console.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LinkRequest {
    pub os_account: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LinkResponse {
    /// `ok`, `bad_credentials`, `locked`, `not_allowed`, `disabled`, `unknown`.
    pub result: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// With `locked`: seconds until the person or device may try again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after_secs: Option<u64>,
}

impl LinkResponse {
    pub fn only(result: &str) -> Self {
        LinkResponse {
            result: result.into(),
            tenant_id: None,
            user_id: None,
            username: None,
            retry_after_secs: None,
        }
    }
}

/// Characters of a link code (RFC 4648 base32); typed codes read 0, 1 and 8 as O, I and B.
const LINK_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
/// Characters in a link code (80 bits), shown in groups of four.
pub const LINK_CODE_LEN: usize = 16;

/// A new one-time link code as shown to the admin (`ABCD-EFGH-…`).
pub fn new_link_code(rng: &mut impl rand::RngCore) -> String {
    let mut out = String::new();
    for i in 0..LINK_CODE_LEN {
        if i > 0 && i % 4 == 0 {
            out.push('-');
        }
        out.push(LINK_ALPHABET[(rng.next_u32() % 32) as usize] as char);
    }
    out
}

/// A typed link code in its stored form (upper case, no separators), or None if it can't be one.
pub fn normalize_link_code(s: &str) -> Option<String> {
    let mut out = String::new();
    for c in s.chars() {
        let c = match c.to_ascii_uppercase() {
            '-' | ' ' => continue,
            '0' => 'O',
            '1' => 'I',
            '8' => 'B',
            c => c,
        };
        if !LINK_ALPHABET.contains(&(c as u32 as u8)) || !c.is_ascii() {
            return None;
        }
        out.push(c);
    }
    (out.len() == LINK_CODE_LEN).then_some(out)
}

/// An OS account name as the agent sends it: 1–256 characters, no control characters.
pub fn valid_os_account(s: &str) -> bool {
    !s.is_empty() && s.chars().count() <= 256 && !s.chars().any(char::is_control)
}

/// Size and time facts every answer carries.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Usage {
    /// Bytes the person stores now.
    pub used: i64,
    /// The person's limit (per person, group or default).
    pub limit: i64,
    /// RFC 3339; devices clamp item times to a day past it.
    pub server_time: String,
}

/// `GET /device/v1/user-sync/vault?os_account=`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultResponse {
    pub tenant_id: Uuid,
    pub user_id: Uuid,
    /// None until the first device makes a vault (or after a reset).
    #[serde(default)]
    pub header: Option<VaultHeader>,
    /// 0 when there is no header.
    #[serde(default)]
    pub header_version: i64,
    /// Argon2id memory (KiB) a device uses when it makes a new vault or changes the password
    /// (server setting `user_sync.kdf_memory_mb`); absent from older servers: use the default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf_m_kib: Option<u32>,
    #[serde(flatten)]
    pub usage: Usage,
}

/// `PUT /device/v1/user-sync/vault`: create or replace the header. `base_header_version` is the
/// `header_version` the device read (with `header: null` when it creates the vault: 0 for a new
/// person, higher after a reset).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PutVault {
    pub os_account: String,
    pub header: VaultHeader,
    pub base_header_version: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PutVaultResponse {
    /// `ok` or `conflict` (someone else changed it: fetch and retry).
    pub result: String,
    pub header_version: i64,
}

/// One stored item as the server holds it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WireItem {
    /// 64 hex characters (keyed hash; opaque to the server).
    pub item_id: String,
    pub version: i64,
    /// Base64url sealed item (crypto::Unlocked::seal_item).
    pub ciphertext: String,
    /// A deleted item, kept so other devices apply the delete; expires after the tombstone days.
    #[serde(default)]
    pub tombstone: bool,
    /// Device that wrote it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<Uuid>,
    pub updated_at: String,
}

/// `GET /device/v1/user-sync/items?os_account=&since=&limit=`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PullResponse {
    pub items: Vec<WireItem>,
    /// Pass back as `since` for the next page or the next pull.
    pub cursor: i64,
    pub more: bool,
    /// The oldest cursor still complete: a device whose last cursor is older (tombstones expired
    /// since) must do a full comparison instead of trusting the changes alone.
    pub complete_since: i64,
    #[serde(flatten)]
    pub usage: Usage,
}

/// One change in a push.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Change {
    pub item_id: String,
    /// The version the device merged from; 0 for a new item. The stored version becomes
    /// `base_version + 1`, which is the version the device sealed the item for.
    pub base_version: i64,
    pub ciphertext: String,
    #[serde(default)]
    pub tombstone: bool,
}

/// `POST /device/v1/user-sync/items`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PushRequest {
    pub os_account: String,
    /// The header version the device encrypted with; refused (`stale_vault`) if the vault was
    /// replaced or reset meanwhile.
    pub header_version: i64,
    pub changes: Vec<Change>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChangeResult {
    pub item_id: String,
    /// `ok` or `conflict`.
    pub result: String,
    /// The stored version (`ok`) or the current one (`conflict`).
    pub version: i64,
    /// The current item on a conflict, so the device can merge without another request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current: Option<WireItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PushResponse {
    /// `ok`, or for the whole batch `over_limit` (with `which`) or `stale_vault`.
    pub result: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub which: Option<String>,
    #[serde(default)]
    pub results: Vec<ChangeResult>,
    #[serde(flatten)]
    pub usage: Usage,
}

/// True for a well-formed item ID (64 lowercase hex characters).
pub fn valid_item_id(id: &str) -> bool {
    id.len() == 64
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Size the server counts for an item: the decoded ciphertext plus a fixed 96 bytes of row
/// overhead (ID, version, times), so many tiny items can't evade the limit.
pub fn stored_size(ciphertext: &str) -> i64 {
    (ciphertext.len() as i64 * 3) / 4 + 96
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn item_ids_and_sizes() {
        assert!(valid_item_id(&"ab".repeat(32)));
        assert!(!valid_item_id(&"AB".repeat(32)));
        assert!(!valid_item_id("abc"));
        assert_eq!(stored_size("AAAA"), 3 + 96);
    }

    #[test]
    fn link_codes() {
        use rand::SeedableRng;
        let code = new_link_code(&mut rand::rngs::StdRng::seed_from_u64(1));
        assert_eq!(code.len(), 19);
        let n = normalize_link_code(&code).unwrap();
        assert_eq!(
            normalize_link_code(&code.to_lowercase().replace('-', " ")),
            Some(n.clone())
        );
        assert_eq!(
            normalize_link_code("abcd-efgh-ijkl-mn0p").as_deref(),
            Some("ABCDEFGHIJKLMNOP")
        );
        assert!(normalize_link_code("abcd").is_none());
        assert!(normalize_link_code("abcd-efgh-ijkl-mn9p").is_none());
        assert!(valid_os_account(r"DESKTOP\alice"));
        assert!(!valid_os_account("a\nb"));
        assert!(!valid_os_account(""));
    }

    #[test]
    fn unknown_fields_are_ignored() {
        let r: PushResponse = serde_json::from_str(
            r#"{"result":"ok","results":[],"used":1,"limit":2,"server_time":"x","later_field":true}"#,
        )
        .unwrap();
        assert_eq!(r.usage.limit, 2);
    }
}
