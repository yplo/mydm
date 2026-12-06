// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Credential vault: sealed escrow of device admin passwords and the rollback rules
//! (PLAN.md, "Credential vault: rotating device admin accounts"; docs/contracts/v1.md §13).
//!
//! The agent makes the password on the device and seals it to the tenant's **vault key** (X25519,
//! role `vault` in the signed key manifest), so only the server holding that key's private half can
//! open it and a forged server can't collect passwords. Escrow first, then change: the agent sets a
//! password only after the server has confirmed it stored (and could open) that sealed copy.
//!
//! `vault_seal@1`: an ephemeral X25519 key per item; `key = HKDF-SHA256(ikm = X25519(e, V),
//! salt = epk || vault_pk, info = "mydm vault_seal@1")`; XChaCha20-Poly1305 with a random 24-byte
//! nonce; AAD = [`aad`] (tenant, device, account), so a sealed item can't be replayed for another
//! device or account.

use crate::envelope::{b64, unb64, KeyManifest, ManifestKey};
use crate::keys::{KeyRole, KeyStatus};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use chrono::{DateTime, Utc};
use rand::{Rng, RngCore};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use x25519_dalek::{PublicKey, StaticSecret};

pub const SEAL_FORMAT: &str = "vault_seal@1";
pub const VAULT_ALG: &str = "x25519";
const HKDF_INFO: &[u8] = b"mydm vault_seal@1";

/// Default password length and the bounds the schema allows.
pub const DEFAULT_LENGTH: usize = 24;
pub const MIN_LENGTH: usize = 12;
pub const MAX_LENGTH: usize = 128;

/// A sealed item as it travels and is stored. Binary fields are base64url without padding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sealed {
    pub format: String,
    /// The vault key it is sealed to.
    pub kid: String,
    /// Ephemeral X25519 public key.
    pub epk: String,
    pub nonce: String,
    pub ct: String,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VaultError {
    #[error("unsupported seal format `{0}`")]
    Format(String),
    #[error("bad encoding: {0}")]
    Encoding(&'static str),
    #[error("sealed item does not open (wrong key, device or account)")]
    Open,
}

/// Associated data binding a sealed password to its tenant, device and account.
pub fn aad(tenant_id: Uuid, device_id: Uuid, account: &str) -> String {
    format!("{SEAL_FORMAT}\n{tenant_id}\n{device_id}\n{account}")
}

fn derive(shared: &[u8; 32], epk: &[u8; 32], vault_pk: &[u8; 32]) -> [u8; 32] {
    let mut salt = [0u8; 64];
    salt[..32].copy_from_slice(epk);
    salt[32..].copy_from_slice(vault_pk);
    let hk = hkdf::Hkdf::<sha2::Sha256>::new(Some(&salt), shared);
    let mut key = [0u8; 32];
    hk.expand(HKDF_INFO, &mut key)
        .expect("32 bytes is a valid HKDF output length");
    key
}

/// Seal with a given ephemeral secret and nonce (test vectors); use [`seal`] otherwise.
pub fn seal_with(
    kid: &str,
    vault_pk: &[u8; 32],
    aad: &str,
    plaintext: &[u8],
    ephemeral: [u8; 32],
    nonce: [u8; 24],
) -> Sealed {
    let e = StaticSecret::from(ephemeral);
    let epk = PublicKey::from(&e);
    let shared = e.diffie_hellman(&PublicKey::from(*vault_pk));
    let key = derive(shared.as_bytes(), epk.as_bytes(), vault_pk);
    let ct = XChaCha20Poly1305::new((&key).into())
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: aad.as_bytes(),
            },
        )
        .expect("encryption does not fail");
    Sealed {
        format: SEAL_FORMAT.into(),
        kid: kid.into(),
        epk: b64(epk.as_bytes()),
        nonce: b64(&nonce),
        ct: b64(&ct),
    }
}

/// Seal `plaintext` to the vault public key `vault_pk` (named `kid`).
pub fn seal(kid: &str, vault_pk: &[u8; 32], aad: &str, plaintext: &[u8]) -> Sealed {
    let mut e = [0u8; 32];
    let mut n = [0u8; 24];
    rand::rngs::OsRng.fill_bytes(&mut e);
    rand::rngs::OsRng.fill_bytes(&mut n);
    seal_with(kid, vault_pk, aad, plaintext, e, n)
}

fn arr<const N: usize>(s: &str, what: &'static str) -> Result<[u8; N], VaultError> {
    unb64(s)
        .and_then(|b| b.try_into().ok())
        .ok_or(VaultError::Encoding(what))
}

/// Open a sealed item with the vault private key.
pub fn open(secret: &[u8; 32], sealed: &Sealed, aad: &str) -> Result<Vec<u8>, VaultError> {
    if sealed.format != SEAL_FORMAT {
        return Err(VaultError::Format(sealed.format.clone()));
    }
    let epk: [u8; 32] = arr(&sealed.epk, "epk")?;
    let nonce: [u8; 24] = arr(&sealed.nonce, "nonce")?;
    let ct = unb64(&sealed.ct).ok_or(VaultError::Encoding("ct"))?;
    let s = StaticSecret::from(*secret);
    let vault_pk = PublicKey::from(&s);
    let shared = s.diffie_hellman(&PublicKey::from(epk));
    let key = derive(shared.as_bytes(), &epk, vault_pk.as_bytes());
    XChaCha20Poly1305::new((&key).into())
        .decrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &ct,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| VaultError::Open)
}

/// The public half of a vault private key (base64url), as listed in the key manifest.
pub fn public_key_of(secret: &[u8; 32]) -> [u8; 32] {
    *PublicKey::from(&StaticSecret::from(*secret)).as_bytes()
}

/// The version number inside a kid such as `vault-3-1f2e…` (0 if it has none).
fn kid_version(kid: &str) -> i64 {
    kid.split('-')
        .nth(1)
        .and_then(|v| v.parse().ok())
        .unwrap_or(0)
}

/// The vault key a device seals to: from the verified key manifest, role `vault`, alg `x25519`,
/// not revoked and valid now; the `active` one first, otherwise the newest `next` one (announced
/// during a rotation, which the server can already open).
pub fn vault_key(manifest: &KeyManifest, now: DateTime<Utc>) -> Option<&ManifestKey> {
    let usable = |k: &&ManifestKey| {
        k.role == KeyRole::Vault
            && k.alg == VAULT_ALG
            && k.status.verifies()
            && !manifest.revoked.contains(&k.kid)
            && now <= k.valid_until
            && unb64(&k.public_key).is_some_and(|b| b.len() == 32)
    };
    let pick = |st: KeyStatus| {
        manifest
            .keys
            .iter()
            .filter(usable)
            .filter(move |k| k.status == st)
            .max_by_key(|k| kid_version(&k.kid))
    };
    pick(KeyStatus::Active).or_else(|| pick(KeyStatus::Next))
}

/// Character sets for generated passwords. Symbols are limited to ones that type the same on
/// common keyboard layouts and need no quoting in a shell.
const LOWER: &[u8] = b"abcdefghijkmnopqrstuvwxyz";
const UPPER: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
const DIGITS: &[u8] = b"23456789";
const SYMBOLS: &[u8] = b"!#%+-=?@^_";

/// A new random password of `length` characters (clamped to 12-128): every class at least once,
/// easily confused characters (0/O, 1/l/I) left out. `symbols = false` gives letters and digits only.
pub fn generate_password(length: usize, symbols: bool) -> String {
    let length = length.clamp(MIN_LENGTH, MAX_LENGTH);
    let mut rng = rand::rngs::OsRng;
    let mut classes: Vec<&[u8]> = vec![LOWER, UPPER, DIGITS];
    if symbols {
        classes.push(SYMBOLS);
    }
    let all: Vec<u8> = classes.iter().flat_map(|c| c.iter().copied()).collect();
    let mut out: Vec<u8> = classes
        .iter()
        .map(|c| c[rng.gen_range(0..c.len())])
        .collect();
    while out.len() < length {
        out.push(all[rng.gen_range(0..all.len())]);
    }
    // Fisher-Yates, so the guaranteed characters are not always first.
    for i in (1..out.len()).rev() {
        out.swap(i, rng.gen_range(0..=i));
    }
    String::from_utf8(out).expect("ASCII")
}

/// A new random state epoch (128 bits, hex): the agent takes a fresh one with every rotation, so a
/// device restored from a snapshot reports an epoch the server has seen before, not the current one.
pub fn new_epoch() -> String {
    let mut b = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut b);
    hex::encode(b)
}

// ---- /device/v1/credentials wire types (additive in v1) ----

/// Why a rotation happens. Unknown values parse to `Unknown` (must-ignore).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RotateReason {
    /// No password escrowed yet for this account.
    Initial,
    /// The rotation interval passed.
    Schedule,
    /// An admin viewed the current password and the grace period passed.
    Viewed,
    /// Asked for from the console or API.
    Requested,
    /// The device came back from a snapshot or backup.
    Rollback,
    /// The device holds a version the vault doesn't know (server restored from a backup, or the
    /// agent lost its state).
    UnknownToVault,
    /// A previous rotation was interrupted: it is unclear whether the account took the password.
    Interrupted,
    /// The account's password was changed on the device outside the MDM.
    LocalChange,
    /// A checkout ended (checked in, or its time ran out).
    CheckoutEnded,
    /// A break-glass code was used on the device (contract §27): single use, a new one follows.
    Used,
    #[serde(other)]
    Unknown,
}

impl RotateReason {
    pub fn as_str(self) -> &'static str {
        match self {
            RotateReason::Initial => "initial",
            RotateReason::Schedule => "schedule",
            RotateReason::Viewed => "viewed",
            RotateReason::Requested => "requested",
            RotateReason::Rollback => "rollback",
            RotateReason::UnknownToVault => "unknown_to_vault",
            RotateReason::Interrupted => "interrupted",
            RotateReason::LocalChange => "local_change",
            RotateReason::CheckoutEnded => "checkout_ended",
            RotateReason::Used => "used",
            RotateReason::Unknown => "unknown",
        }
    }
}

/// `POST /device/v1/credentials/escrow`: store the next version before the account changes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EscrowRequest {
    pub account: String,
    /// The epoch the agent will hold once this version is set.
    pub epoch: String,
    pub sealed: Sealed,
    pub reason: RotateReason,
    /// Version the agent held before this one (`None` for the first).
    #[serde(default)]
    pub previous_counter: Option<i64>,
    /// The device's boot identifier (Linux `boot_id`, Windows last boot time), for the history.
    #[serde(default)]
    pub boot_id: Option<String>,
    /// BitLocker accounts: where the volume is mounted (`C:`), shown in the console.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// BitLocker accounts: the recovery key ID (protector GUID) when it is already known, i.e. an
    /// existing key escrowed as it is. A new key gets its ID when it is added (`applied`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EscrowResponse {
    /// Rotation counter the server assigned: always the next free number, never reused.
    pub counter: i64,
}

/// `POST /device/v1/credentials/applied`: the outcome of setting an escrowed version.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppliedRequest {
    pub account: String,
    pub counter: i64,
    pub ok: bool,
    #[serde(default)]
    pub detail: Option<String>,
    /// BitLocker accounts: the recovery key ID Windows gave the new protector.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
}

/// One managed account as the agent holds it, reported every round.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AccountReport {
    pub account: String,
    /// Version the account is set to, as far as the agent knows; `None` if it never rotated it.
    #[serde(default)]
    pub counter: Option<i64>,
    #[serde(default)]
    pub epoch: Option<String>,
    /// A version escrowed but not confirmed set (interrupted rotation).
    #[serde(default)]
    pub pending_counter: Option<i64>,
    #[serde(default)]
    pub boot_id: Option<String>,
    /// Hours a viewed password stays valid before rotation (policy setting).
    #[serde(default)]
    pub grace_hours: Option<u32>,
    /// BitLocker accounts: where the volume is mounted now (`C:`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

/// `POST /device/v1/credentials/status`
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StatusRequest {
    #[serde(default)]
    pub accounts: Vec<AccountReport>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountInstruction {
    pub account: String,
    pub rotate: bool,
    #[serde(default)]
    pub reason: Option<RotateReason>,
    /// The password is checked out until then: the agent makes no rotation of its own (schedule,
    /// local change) before it. The server still asks for one when needed (rollback, request).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hold_until: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StatusResponse {
    #[serde(default)]
    pub accounts: Vec<AccountInstruction>,
}

/// Account names the agent and the server accept: a local account ([`valid_local_account`]) or a
/// BitLocker volume ([`is_bitlocker_account`]).
pub fn valid_account(a: &str) -> bool {
    valid_local_account(a)
        || is_bitlocker_account(a)
        || is_luks_account(a)
        || is_breakglass_account(a)
}

// ---- Break-glass codes (docs/contracts/v1.md §27) ----

/// Vault accounts for break-glass codes are `breakglass:` + the `unlock@1` action.
pub const BREAKGLASS_PREFIX: &str = "breakglass:";

/// Whether `a` names a break-glass code (`breakglass:<action>` for a known `unlock@1` action).
pub fn is_breakglass_account(a: &str) -> bool {
    a.strip_prefix(BREAKGLASS_PREFIX)
        .is_some_and(|x| crate::unlock::ACTIONS.contains(&x))
}

/// The vault account of an action's break-glass code.
pub fn breakglass_account(action: &str) -> String {
    format!("{BREAKGLASS_PREFIX}{action}")
}

/// A disk recovery key (BitLocker or LUKS), not a password: viewing one needs
/// `secret.view_recovery_key` too.
pub fn is_recovery_key_account(a: &str) -> bool {
    is_bitlocker_account(a) || is_luks_account(a)
}

// ---- LUKS recovery keys (docs/contracts/v1.md §22) ----

/// Vault accounts for LUKS volumes are `luks:` + the LUKS header UUID (lower case).
pub const LUKS_PREFIX: &str = "luks:";

/// Whether `a` names a LUKS volume (`luks:<uuid>`, lower case).
pub fn is_luks_account(a: &str) -> bool {
    a.strip_prefix(LUKS_PREFIX)
        .is_some_and(|g| is_guid(g) && !g.bytes().any(|c| c.is_ascii_uppercase()))
}

/// The vault account for a LUKS header UUID.
pub fn luks_account(uuid: &str) -> Option<String> {
    let g = uuid.trim();
    is_guid(g).then(|| format!("{LUKS_PREFIX}{}", g.to_ascii_lowercase()))
}

/// The modhex alphabet systemd uses for recovery keys (types the same on most keyboard layouts).
const MODHEX: &[u8] = b"cbdefghijklnrtuv";

/// A new LUKS recovery key in systemd-cryptenroll's shape: 8 groups of 8 modhex characters
/// (256 bits), made on the device.
pub fn generate_luks_recovery_key() -> String {
    let mut rng = rand::rngs::OsRng;
    (0..8)
        .map(|_| {
            (0..8)
                .map(|_| MODHEX[rng.gen_range(0..16)] as char)
                .collect::<String>()
        })
        .collect::<Vec<_>>()
        .join("-")
}

/// Whether `p` has the shape of [`generate_luks_recovery_key`].
pub fn valid_luks_recovery_key(p: &str) -> bool {
    let g: Vec<&str> = p.split('-').collect();
    g.len() == 8
        && g.iter()
            .all(|x| x.len() == 8 && x.bytes().all(|c| MODHEX.contains(&c)))
}

/// A local user name, or `builtin` (the built-in administrator: RID 500 on Windows, `root` on
/// Linux).
pub fn valid_local_account(a: &str) -> bool {
    !a.is_empty()
        && a.len() <= 64
        && a.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '$'))
        && !a.starts_with('-')
}

// ---- BitLocker recovery keys (docs/contracts/v1.md §15) ----

/// Vault accounts for BitLocker volumes are `bitlocker:` + the volume GUID (lower case, no
/// braces). `:` is never in a local account name, so the two can't collide.
pub const BITLOCKER_PREFIX: &str = "bitlocker:";

fn is_guid(g: &str) -> bool {
    let b = g.as_bytes();
    b.len() == 36
        && b.iter().enumerate().all(|(i, c)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                *c == b'-'
            } else {
                c.is_ascii_hexdigit()
            }
        })
}

/// Whether `a` names a BitLocker volume (`bitlocker:<guid>`, lower case).
pub fn is_bitlocker_account(a: &str) -> bool {
    a.strip_prefix(BITLOCKER_PREFIX)
        .is_some_and(|g| is_guid(g) && !g.bytes().any(|c| c.is_ascii_uppercase()))
}

/// The vault account for a volume, from its Windows volume path (`\\?\Volume{GUID}\`), `{GUID}`
/// or a bare GUID.
pub fn bitlocker_account(volume: &str) -> Option<String> {
    let g = volume
        .trim()
        .trim_start_matches(r"\\?\")
        .trim_start_matches("Volume")
        .trim_end_matches('\\')
        .trim_start_matches('{')
        .trim_end_matches('}');
    is_guid(g).then(|| format!("{BITLOCKER_PREFIX}{}", g.to_ascii_lowercase()))
}

/// A recovery key ID as Windows shows it: `{GUID}` in upper case.
pub fn normalize_key_id(id: &str) -> Option<String> {
    let g = id.trim().trim_start_matches('{').trim_end_matches('}');
    is_guid(g).then(|| format!("{{{}}}", g.to_ascii_uppercase()))
}

/// A new BitLocker recovery password: 8 groups of 6 digits, each a multiple of 11 below 720 896
/// (`11 * k` for a random 16-bit `k`), 128 bits in all. Made on the device, like every password.
pub fn generate_recovery_password() -> String {
    let mut rng = rand::rngs::OsRng;
    (0..8)
        .map(|_| format!("{:06}", u32::from(rng.gen::<u16>()) * 11))
        .collect::<Vec<_>>()
        .join("-")
}

/// Whether `p` has the shape of a BitLocker recovery password (the check Windows applies).
pub fn valid_recovery_password(p: &str) -> bool {
    let groups: Vec<&str> = p.split('-').collect();
    groups.len() == 8
        && groups.iter().all(|g| {
            g.len() == 6
                && g.bytes().all(|c| c.is_ascii_digit())
                && g.parse::<u32>().is_ok_and(|n| n % 11 == 0 && n < 720_896)
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::envelope::KEY_MANIFEST_FORMAT;

    #[test]
    fn seal_and_open() {
        let sk = [7u8; 32];
        let pk = public_key_of(&sk);
        let dev = Uuid::now_v7();
        let a = aad(crate::DEFAULT_TENANT_ID, dev, "builtin");
        let s = seal("vault-1-x", &pk, &a, b"pa55word");
        assert_eq!(open(&sk, &s, &a).unwrap(), b"pa55word");
        // Bound to the device and account.
        let other = aad(crate::DEFAULT_TENANT_ID, Uuid::now_v7(), "builtin");
        assert_eq!(open(&sk, &s, &other), Err(VaultError::Open));
        assert_eq!(
            open(&sk, &s, &aad(crate::DEFAULT_TENANT_ID, dev, "root")),
            Err(VaultError::Open)
        );
        // Wrong key.
        assert_eq!(open(&[8u8; 32], &s, &a), Err(VaultError::Open));
        let mut bad = s.clone();
        bad.format = "vault_seal@9".into();
        assert!(matches!(open(&sk, &bad, &a), Err(VaultError::Format(_))));
    }

    #[test]
    fn passwords() {
        for symbols in [true, false] {
            let p = generate_password(24, symbols);
            assert_eq!(p.len(), 24);
            assert!(p.bytes().any(|b| LOWER.contains(&b)));
            assert!(p.bytes().any(|b| UPPER.contains(&b)));
            assert!(p.bytes().any(|b| DIGITS.contains(&b)));
            assert_eq!(p.bytes().any(|b| SYMBOLS.contains(&b)), symbols);
            assert!(!p.contains(['0', 'O', '1', 'l', 'I']));
        }
        assert_eq!(generate_password(3, true).len(), MIN_LENGTH);
        assert_eq!(generate_password(1000, true).len(), MAX_LENGTH);
        assert_ne!(generate_password(24, true), generate_password(24, true));
    }

    fn mk(kid: &str, role: KeyRole, alg: &str, status: KeyStatus) -> ManifestKey {
        ManifestKey {
            kid: kid.into(),
            role,
            alg: alg.into(),
            public_key: b64(&[1u8; 32]),
            status,
            valid_from: "2026-01-01T00:00:00Z".parse().unwrap(),
            valid_until: "2028-01-01T00:00:00Z".parse().unwrap(),
        }
    }

    #[test]
    fn picks_the_vault_key() {
        let now: DateTime<Utc> = "2026-12-01T00:00:00Z".parse().unwrap();
        let mut m = KeyManifest {
            format: KEY_MANIFEST_FORMAT.into(),
            tenant_id: crate::DEFAULT_TENANT_ID,
            version: 3,
            issued_at: now,
            trust_roots: vec![],
            keys: vec![
                mk(
                    "command-1-a",
                    KeyRole::Command,
                    "ed25519",
                    KeyStatus::Active,
                ),
                mk("vault-2-b", KeyRole::Vault, VAULT_ALG, KeyStatus::Next),
            ],
            revoked: vec![],
            require_algs: vec![],
        };
        assert_eq!(vault_key(&m, now).unwrap().kid, "vault-2-b");
        m.keys.push(mk(
            "vault-1-c",
            KeyRole::Vault,
            VAULT_ALG,
            KeyStatus::Active,
        ));
        assert_eq!(vault_key(&m, now).unwrap().kid, "vault-1-c");
        m.revoked.push("vault-1-c".into());
        assert_eq!(vault_key(&m, now).unwrap().kid, "vault-2-b");
        m.keys.retain(|k| k.role != KeyRole::Vault);
        m.keys.push(mk(
            "vault-3-d",
            KeyRole::Vault,
            "ed25519",
            KeyStatus::Active,
        ));
        assert!(vault_key(&m, now).is_none(), "only x25519 keys seal");
    }

    #[test]
    fn reasons_and_accounts() {
        let r: RotateReason = serde_json::from_str("\"quantum\"").unwrap();
        assert_eq!(r, RotateReason::Unknown);
        assert_eq!(
            serde_json::to_string(&RotateReason::UnknownToVault).unwrap(),
            "\"unknown_to_vault\""
        );
        assert!(valid_account("builtin") && valid_account("mdm-admin") && valid_account("root"));
        assert!(!valid_account("") && !valid_account("-x") && !valid_account("a b"));
        assert!(!valid_account("a;rm") && !valid_account(&"a".repeat(65)));
    }

    #[test]
    fn bitlocker_accounts_and_keys() {
        let a = bitlocker_account(r"\\?\Volume{6A1D2B3C-0000-4E5F-9A8B-1C2D3E4F5A6B}\").unwrap();
        assert_eq!(a, "bitlocker:6a1d2b3c-0000-4e5f-9a8b-1c2d3e4f5a6b");
        assert_eq!(
            bitlocker_account("{6A1D2B3C-0000-4E5F-9A8B-1C2D3E4F5A6B}").as_deref(),
            Some(a.as_str())
        );
        assert!(valid_account(&a) && is_bitlocker_account(&a) && !valid_local_account(&a));
        assert!(!is_bitlocker_account("bitlocker:C") && !valid_account("bitlocker:C"));
        assert!(!is_bitlocker_account(
            "bitlocker:6A1D2B3C-0000-4E5F-9A8B-1C2D3E4F5A6B"
        ));
        assert!(bitlocker_account("C:").is_none());
        assert_eq!(
            normalize_key_id("1a2b3c4d-0000-4e5f-9a8b-1c2d3e4f5a6b").as_deref(),
            Some("{1A2B3C4D-0000-4E5F-9A8B-1C2D3E4F5A6B}")
        );
        assert!(normalize_key_id("{nope}").is_none());
        for _ in 0..200 {
            let p = generate_recovery_password();
            assert_eq!(p.len(), 55);
            assert!(valid_recovery_password(&p), "{p}");
        }
        assert!(valid_recovery_password(
            "000000-000011-720885-111111-222222-333333-444444-555555"
        ));
        assert!(!valid_recovery_password(
            "000000-000011-720896-111111-222222-333333-444444-555555"
        ));
        assert!(!valid_recovery_password(
            "000001-000011-000022-111111-222222-333333-444444-555555"
        ));
        assert!(!valid_recovery_password("000000-000011"));
    }

    #[test]
    fn luks_accounts_and_keys() {
        let a = luks_account("8B0F0C0A-1111-4222-8333-444455556666").unwrap();
        assert_eq!(a, "luks:8b0f0c0a-1111-4222-8333-444455556666");
        assert!(valid_account(&a) && is_luks_account(&a) && is_recovery_key_account(&a));
        assert!(!is_luks_account("luks:sda3") && !valid_local_account(&a));
        for _ in 0..50 {
            let k = generate_luks_recovery_key();
            assert_eq!(k.len(), 71);
            assert!(valid_luks_recovery_key(&k), "{k}");
        }
        assert!(!valid_luks_recovery_key("cbdefghi-cbdefghi"));
        assert!(!valid_luks_recovery_key(&"aaaaaaaa-".repeat(8)[..71]));
    }
}
