// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! `user_sync@1` encryption: the vault header, its key slots and sealed items
//! (docs/design/user-settings-sync.md, "Cryptography"; docs/contracts/v1.md §36).
//!
//! Everything here runs on the device, in the person's own process. The server stores the
//! [`VaultHeader`] and sealed items and can open none of them.
//!
//! ```text
//! pw_key    = Argon2id(password, salt, m, t, p)                       32 bytes
//! wrap_key  = HKDF-SHA256(ikm = pw_key, info = "mydm user_sync@1 wrap")
//! rec_key   = HKDF-SHA256(ikm = recovery code, salt = vault_id, info = "mydm user_sync@1 recovery")
//! data_key  = 32 random bytes, kid "udk-<n>"
//! check     = HMAC-SHA256(data_key, "mydm user_sync@1 check")[0..16]   key commitment
//! slot      = XChaCha20-Poly1305(wrap_key | rec_key, data_key, aad = slot_aad)
//! ids       = XChaCha20-Poly1305(current data_key, id_secret, aad = ids_aad)
//! item_id   = hex(HMAC-SHA256(id_secret, provider "\n" key))
//! item      = XChaCha20-Poly1305(data_key, canonical JSON of ItemPlain, aad = item_aad)
//! ```
//!
//! The item ID secret is its own random value (not derived from a data key) so item IDs stay the
//! same when the data key is rotated.

use super::{ItemPlain, FORMAT};
use crate::canonical::to_canonical;
use crate::envelope::{b64, unb64};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::BTreeMap;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

pub const KDF_ARGON2ID: &str = "argon2id";
/// Floors a device enforces on any header it is given, so a server can't weaken a vault
/// (design: "Protection against a malicious server").
pub const KDF_MIN_MEMORY_KIB: u32 = 64 * 1024;
pub const KDF_MIN_ITERATIONS: u32 = 3;
pub const KDF_MIN_LANES: u32 = 1;
/// Ceilings, so a forged header can't make a device run out of memory or spin for minutes.
pub const KDF_MAX_MEMORY_KIB: u32 = 1024 * 1024;
pub const KDF_MAX_ITERATIONS: u32 = 10;
pub const KDF_MAX_LANES: u32 = 16;
/// Default for new vaults: 128 MiB, t = 3, p = 4 (server setting `user_sync.kdf_memory_mib`).
pub const KDF_DEFAULT_MEMORY_KIB: u32 = 128 * 1024;
pub const KDF_DEFAULT_ITERATIONS: u32 = 3;
pub const KDF_DEFAULT_LANES: u32 = 4;
/// Shortest sync password the clients accept.
pub const MIN_PASSWORD_CHARS: usize = 12;

const INFO_WRAP: &[u8] = b"mydm user_sync@1 wrap";
const INFO_RECOVERY: &[u8] = b"mydm user_sync@1 recovery";
const CHECK_MSG: &[u8] = b"mydm user_sync@1 check";
/// Binary layout version of a sealed item (first byte).
const ITEM_LAYOUT: u8 = 1;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SyncCryptoError {
    #[error("unsupported vault format `{0}`")]
    Format(String),
    #[error("unsupported key derivation `{0}`")]
    Kdf(String),
    #[error("key derivation parameters out of range")]
    KdfParams,
    #[error("bad encoding: {0}")]
    Encoding(&'static str),
    #[error("wrong password or recovery code")]
    WrongSecret,
    #[error("the vault was replaced: its key doesn't match the one this device holds")]
    KeyMismatch,
    #[error("no data key `{0}` in the vault")]
    UnknownKid(String),
    #[error("item doesn't open (wrong key, user, item or version)")]
    Open,
    #[error("the sync password must be at least {MIN_PASSWORD_CHARS} characters")]
    ShortPassword,
}

/// Argon2id parameters and salt, as stored in the header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Kdf {
    pub alg: String,
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
    /// 16 random bytes, base64url.
    pub salt: String,
}

impl Kdf {
    /// New parameters with a fresh salt. `m_kib` is clamped to the allowed range.
    pub fn new<R: RngCore + CryptoRng>(rng: &mut R, m_kib: u32, t: u32, p: u32) -> Kdf {
        let mut salt = [0u8; 16];
        rng.fill_bytes(&mut salt);
        Kdf {
            alg: KDF_ARGON2ID.into(),
            m_kib: m_kib.clamp(KDF_MIN_MEMORY_KIB, KDF_MAX_MEMORY_KIB),
            t: t.clamp(KDF_MIN_ITERATIONS, KDF_MAX_ITERATIONS),
            p: p.clamp(KDF_MIN_LANES, KDF_MAX_LANES),
            salt: b64(&salt),
        }
    }

    /// Refuses parameters below the floor or above the ceiling.
    pub fn check(&self) -> Result<(), SyncCryptoError> {
        if self.alg != KDF_ARGON2ID {
            return Err(SyncCryptoError::Kdf(self.alg.clone()));
        }
        let salt_ok = unb64(&self.salt).is_some_and(|s| s.len() >= 16);
        if !salt_ok
            || !(KDF_MIN_MEMORY_KIB..=KDF_MAX_MEMORY_KIB).contains(&self.m_kib)
            || !(KDF_MIN_ITERATIONS..=KDF_MAX_ITERATIONS).contains(&self.t)
            || !(KDF_MIN_LANES..=KDF_MAX_LANES).contains(&self.p)
            || self.m_kib < 8 * self.p
        {
            return Err(SyncCryptoError::KdfParams);
        }
        Ok(())
    }

    fn salt_bytes(&self) -> Result<Vec<u8>, SyncCryptoError> {
        unb64(&self.salt).ok_or(SyncCryptoError::Encoding("salt"))
    }

    /// Argon2id over the password: the expensive step, run only when the password is typed.
    pub fn password_key(&self, password: &str) -> Result<Zeroizing<[u8; 32]>, SyncCryptoError> {
        self.check()?;
        let params = Params::new(self.m_kib, self.t, self.p, Some(32))
            .map_err(|_| SyncCryptoError::KdfParams)?;
        let mut out = Zeroizing::new([0u8; 32]);
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into(password.as_bytes(), &self.salt_bytes()?, out.as_mut())
            .map_err(|_| SyncCryptoError::KdfParams)?;
        Ok(out)
    }
}

/// A data key wrapped for one way of unlocking.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Slot {
    /// `password` or `recovery`.
    pub kind: String,
    pub nonce: String,
    pub ct: String,
}

/// One data key in the header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataKeyEntry {
    pub kid: String,
    /// `current` (items are written with it) or `previous` (still being re-encrypted away from).
    pub status: String,
    /// HMAC of the key: proves an opened key is the one items were written with.
    pub check: String,
    pub slots: Vec<Slot>,
}

/// The item ID secret, sealed under the current data key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedIds {
    pub kid: String,
    pub nonce: String,
    pub ct: String,
}

/// What the server stores for a person (besides `header_version`, which it manages).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultHeader {
    pub format: String,
    /// 16 random bytes, base64url; new on every reset.
    pub vault_id: String,
    pub kdf: Kdf,
    pub keys: Vec<DataKeyEntry>,
    pub ids: SealedIds,
}

/// Whose vault: bound into every AAD so nothing can be moved to another tenant or person.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Owner {
    pub tenant: Uuid,
    pub user: Uuid,
}

pub fn slot_aad(o: Owner, vault_id: &str, kind: &str, kid: &str) -> String {
    format!(
        "{FORMAT}|slot|{}|{}|{vault_id}|{kind}|{kid}",
        o.tenant, o.user
    )
}

pub fn ids_aad(o: Owner, vault_id: &str, kid: &str) -> String {
    format!("{FORMAT}|ids|{}|{}|{vault_id}|{kid}", o.tenant, o.user)
}

pub fn item_aad(o: Owner, vault_id: &str, item_id: &str, version: i64, kid: &str) -> String {
    format!(
        "{FORMAT}|item|{}|{}|{vault_id}|{item_id}|{version}|{kid}",
        o.tenant, o.user
    )
}

fn hkdf32(ikm: &[u8], salt: Option<&[u8]>, info: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(salt, ikm)
        .expand(info, out.as_mut())
        .expect("32 bytes is a valid HKDF length");
    out
}

fn check_of(key: &[u8; 32]) -> String {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("any key length");
    mac.update(CHECK_MSG);
    b64(&mac.finalize().into_bytes()[..16])
}

fn seal<R: RngCore + CryptoRng>(
    rng: &mut R,
    key: &[u8; 32],
    plain: &[u8],
    aad: &str,
) -> ([u8; 24], Vec<u8>) {
    let mut nonce = [0u8; 24];
    rng.fill_bytes(&mut nonce);
    let ct = XChaCha20Poly1305::new(key.into())
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plain,
                aad: aad.as_bytes(),
            },
        )
        .expect("encryption of an in-memory buffer");
    (nonce, ct)
}

fn open(key: &[u8; 32], nonce: &[u8], ct: &[u8], aad: &str) -> Option<Zeroizing<Vec<u8>>> {
    if nonce.len() != 24 {
        return None;
    }
    XChaCha20Poly1305::new(key.into())
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: ct,
                aad: aad.as_bytes(),
            },
        )
        .ok()
        .map(Zeroizing::new)
}

fn to_key(v: &[u8]) -> Option<Zeroizing<[u8; 32]>> {
    let arr: [u8; 32] = v.try_into().ok()?;
    Some(Zeroizing::new(arr))
}

/// The opened vault: every data key the header lists, the current one, and the item ID secret.
/// Kept in memory, or remembered on the device through the OS credential store
/// ([`Unlocked::to_remembered`]).
#[derive(Clone)]
pub struct Unlocked {
    pub vault_id: String,
    pub current: String,
    keys: BTreeMap<String, Zeroizing<[u8; 32]>>,
    id_secret: Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for Unlocked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Unlocked")
            .field("vault_id", &self.vault_id)
            .field("current", &self.current)
            .field("kids", &self.keys.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

/// What a device keeps in the OS credential store (base64url fields; never logged).
#[derive(Clone, Serialize, Deserialize)]
pub struct Remembered {
    pub format: String,
    pub vault_id: String,
    pub current: String,
    pub keys: BTreeMap<String, String>,
    pub id_secret: String,
}

impl Drop for Remembered {
    fn drop(&mut self) {
        for v in self.keys.values_mut() {
            v.zeroize();
        }
        self.id_secret.zeroize();
    }
}

/// A recovery code: 128 random bits, shown once as 26 base32 characters in groups of four.
#[derive(Clone, PartialEq, Eq)]
pub struct RecoveryCode(Zeroizing<[u8; 16]>);

impl std::fmt::Debug for RecoveryCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RecoveryCode(…)")
    }
}

const B32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

impl RecoveryCode {
    pub fn random<R: RngCore + CryptoRng>(rng: &mut R) -> RecoveryCode {
        let mut b = Zeroizing::new([0u8; 16]);
        rng.fill_bytes(b.as_mut());
        RecoveryCode(b)
    }

    pub fn from_bytes(b: [u8; 16]) -> RecoveryCode {
        RecoveryCode(Zeroizing::new(b))
    }

    /// `ABCD-EFGH-…-YZ`: 26 characters, groups of four.
    pub fn display(&self) -> String {
        let mut bits: u32 = 0;
        let mut n = 0;
        let mut chars = String::new();
        for &byte in self.0.iter() {
            bits = (bits << 8) | byte as u32;
            n += 8;
            while n >= 5 {
                n -= 5;
                chars.push(B32[((bits >> n) & 31) as usize] as char);
            }
        }
        if n > 0 {
            chars.push(B32[((bits << (5 - n)) & 31) as usize] as char);
        }
        chars
            .as_bytes()
            .chunks(4)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect::<Vec<_>>()
            .join("-")
    }

    /// Reads a code as typed: case, spaces and dashes ignored; `0`, `1`, `8` read as `O`, `I`, `B`.
    pub fn parse(s: &str) -> Option<RecoveryCode> {
        let mut bits: u32 = 0;
        let mut n = 0;
        let mut out = Vec::with_capacity(16);
        let mut count = 0;
        for c in s.chars() {
            let c = match c.to_ascii_uppercase() {
                '-' | ' ' => continue,
                '0' => 'O',
                '1' => 'I',
                '8' => 'B',
                c => c,
            };
            let v = B32.iter().position(|&b| b as char == c)? as u32;
            count += 1;
            bits = (bits << 5) | v;
            n += 5;
            if n >= 8 {
                n -= 8;
                out.push((bits >> n) as u8);
            }
        }
        if count != 26 || out.len() != 16 || bits & ((1 << n) - 1) != 0 {
            return None;
        }
        let arr: [u8; 16] = out.try_into().ok()?;
        Some(RecoveryCode::from_bytes(arr))
    }

    /// Salted with the vault ID (not the password's salt), so a password change keeps it valid.
    fn wrap_key(&self, vault_id: &str) -> Result<Zeroizing<[u8; 32]>, SyncCryptoError> {
        let salt = unb64(vault_id).ok_or(SyncCryptoError::Encoding("vault id"))?;
        Ok(hkdf32(self.0.as_ref(), Some(&salt), INFO_RECOVERY))
    }
}

fn password_wrap_key(kdf: &Kdf, password: &str) -> Result<Zeroizing<[u8; 32]>, SyncCryptoError> {
    let pw = kdf.password_key(password)?;
    Ok(hkdf32(pw.as_ref(), None, INFO_WRAP))
}

/// Checks the password rule the clients enforce (the server can't).
pub fn check_password(password: &str) -> Result<(), SyncCryptoError> {
    if password.chars().count() < MIN_PASSWORD_CHARS {
        return Err(SyncCryptoError::ShortPassword);
    }
    Ok(())
}

fn make_slot<R: RngCore + CryptoRng>(
    rng: &mut R,
    o: Owner,
    vault_id: &str,
    kind: &str,
    kid: &str,
    wrap: &[u8; 32],
    data_key: &[u8; 32],
) -> Slot {
    let (nonce, ct) = seal(rng, wrap, data_key, &slot_aad(o, vault_id, kind, kid));
    Slot {
        kind: kind.into(),
        nonce: b64(&nonce),
        ct: b64(&ct),
    }
}

fn next_kid(header: &VaultHeader) -> String {
    let n = header
        .keys
        .iter()
        .filter_map(|k| k.kid.strip_prefix("udk-")?.parse::<u32>().ok())
        .max()
        .unwrap_or(0);
    format!("udk-{}", n + 1)
}

/// A new vault for a person: fresh salt, data key `udk-1`, ID secret, password slot and,
/// when asked, a recovery slot whose code is returned (to show once).
pub fn new_vault<R: RngCore + CryptoRng>(
    rng: &mut R,
    o: Owner,
    password: &str,
    kdf: Kdf,
    with_recovery: bool,
) -> Result<(VaultHeader, Unlocked, Option<RecoveryCode>), SyncCryptoError> {
    check_password(password)?;
    kdf.check()?;
    let mut vid = [0u8; 16];
    rng.fill_bytes(&mut vid);
    let vault_id = b64(&vid);
    let mut dk = Zeroizing::new([0u8; 32]);
    rng.fill_bytes(dk.as_mut());
    let mut ids = Zeroizing::new([0u8; 32]);
    rng.fill_bytes(ids.as_mut());
    let kid = "udk-1".to_string();
    let wrap = password_wrap_key(&kdf, password)?;
    let mut slots = vec![make_slot(rng, o, &vault_id, "password", &kid, &wrap, &dk)];
    let code = if with_recovery {
        let code = RecoveryCode::random(rng);
        let rw = code.wrap_key(&vault_id)?;
        slots.push(make_slot(rng, o, &vault_id, "recovery", &kid, &rw, &dk));
        Some(code)
    } else {
        None
    };
    let (n, ct) = seal(rng, &dk, ids.as_ref(), &ids_aad(o, &vault_id, &kid));
    let header = VaultHeader {
        format: FORMAT.into(),
        vault_id: vault_id.clone(),
        kdf,
        keys: vec![DataKeyEntry {
            kid: kid.clone(),
            status: "current".into(),
            check: check_of(&dk),
            slots,
        }],
        ids: SealedIds {
            kid: kid.clone(),
            nonce: b64(&n),
            ct: b64(&ct),
        },
    };
    let mut keys = BTreeMap::new();
    keys.insert(kid.clone(), dk);
    Ok((
        header,
        Unlocked {
            vault_id,
            current: kid,
            keys,
            id_secret: ids,
        },
        code,
    ))
}

fn check_header(h: &VaultHeader) -> Result<(), SyncCryptoError> {
    if h.format != FORMAT {
        return Err(SyncCryptoError::Format(h.format.clone()));
    }
    h.kdf.check()?;
    if h.keys.iter().filter(|k| k.status == "current").count() != 1 {
        return Err(SyncCryptoError::Encoding("exactly one current key"));
    }
    Ok(())
}

fn open_with(
    o: Owner,
    h: &VaultHeader,
    kind: &str,
    wrap: &[u8; 32],
) -> Result<Unlocked, SyncCryptoError> {
    check_header(h)?;
    let mut keys = BTreeMap::new();
    for entry in &h.keys {
        let Some(slot) = entry.slots.iter().find(|s| s.kind == kind) else {
            continue;
        };
        let nonce = unb64(&slot.nonce).ok_or(SyncCryptoError::Encoding("slot nonce"))?;
        let ct = unb64(&slot.ct).ok_or(SyncCryptoError::Encoding("slot"))?;
        let plain = open(
            wrap,
            &nonce,
            &ct,
            &slot_aad(o, &h.vault_id, kind, &entry.kid),
        )
        .ok_or(SyncCryptoError::WrongSecret)?;
        let key = to_key(&plain).ok_or(SyncCryptoError::Encoding("data key length"))?;
        if check_of(&key) != entry.check {
            return Err(SyncCryptoError::KeyMismatch);
        }
        keys.insert(entry.kid.clone(), key);
    }
    finish(o, h, keys)
}

fn finish(
    o: Owner,
    h: &VaultHeader,
    keys: BTreeMap<String, Zeroizing<[u8; 32]>>,
) -> Result<Unlocked, SyncCryptoError> {
    let current = h
        .keys
        .iter()
        .find(|k| k.status == "current")
        .expect("checked")
        .kid
        .clone();
    let ck = keys.get(&current).ok_or(SyncCryptoError::WrongSecret)?;
    if h.ids.kid != current {
        return Err(SyncCryptoError::Encoding(
            "ids sealed under a key that isn't current",
        ));
    }
    let nonce = unb64(&h.ids.nonce).ok_or(SyncCryptoError::Encoding("ids nonce"))?;
    let ct = unb64(&h.ids.ct).ok_or(SyncCryptoError::Encoding("ids"))?;
    let ids = open(ck, &nonce, &ct, &ids_aad(o, &h.vault_id, &current))
        .ok_or(SyncCryptoError::KeyMismatch)?;
    let id_secret = to_key(&ids).ok_or(SyncCryptoError::Encoding("ids length"))?;
    Ok(Unlocked {
        vault_id: h.vault_id.clone(),
        current,
        keys,
        id_secret,
    })
}

/// Opens a header with the sync password (runs Argon2id).
pub fn unlock_password(
    o: Owner,
    h: &VaultHeader,
    password: &str,
) -> Result<Unlocked, SyncCryptoError> {
    let wrap = password_wrap_key(&h.kdf, password)?;
    open_with(o, h, "password", &wrap)
}

/// Opens a header with a recovery code.
pub fn unlock_recovery(
    o: Owner,
    h: &VaultHeader,
    code: &RecoveryCode,
) -> Result<Unlocked, SyncCryptoError> {
    check_header(h)?;
    let wrap = code.wrap_key(&h.vault_id)?;
    open_with(o, h, "recovery", &wrap)
}

impl Unlocked {
    /// Accepts a header fetched from the server with the keys this device already holds: refuses
    /// one whose current key or ID secret differs (a reset, or a forged header), so the person must
    /// type their password to move to it. Picks up a new current key only if this device already
    /// holds it. Returns the refreshed state.
    pub fn accept(&self, o: Owner, h: &VaultHeader) -> Result<Unlocked, SyncCryptoError> {
        check_header(h)?;
        if h.vault_id != self.vault_id {
            return Err(SyncCryptoError::KeyMismatch);
        }
        let mut keys = BTreeMap::new();
        for entry in &h.keys {
            match self.keys.get(&entry.kid) {
                Some(k) if check_of(k) == entry.check => {
                    keys.insert(entry.kid.clone(), k.clone());
                }
                Some(_) => return Err(SyncCryptoError::KeyMismatch),
                None => {}
            }
        }
        let next = finish(o, h, keys)?;
        if next.id_secret.as_ref() != self.id_secret.as_ref() {
            return Err(SyncCryptoError::KeyMismatch);
        }
        Ok(next)
    }

    /// Opaque item ID for a provider's natural key.
    pub fn item_id(&self, provider: &str, key: &str) -> String {
        let mut mac =
            <HmacSha256 as Mac>::new_from_slice(self.id_secret.as_ref()).expect("any key length");
        mac.update(provider.as_bytes());
        mac.update(b"\n");
        mac.update(key.as_bytes());
        hex::encode(mac.finalize().into_bytes())
    }

    /// Seals an item for `version` (the server's current version + 1) under the current key.
    /// Layout: `1 | kid length | kid | nonce (24) | ciphertext`, base64url.
    pub fn seal_item<R: RngCore + CryptoRng>(
        &self,
        rng: &mut R,
        o: Owner,
        item_id: &str,
        version: i64,
        item: &ItemPlain,
    ) -> String {
        let key = &self.keys[&self.current];
        let plain = Zeroizing::new(to_canonical(item).expect("item serialises"));
        let (nonce, ct) = seal(
            rng,
            key,
            &plain,
            &item_aad(o, &self.vault_id, item_id, version, &self.current),
        );
        let kid = self.current.as_bytes();
        let mut out = Vec::with_capacity(2 + kid.len() + 24 + ct.len());
        out.push(ITEM_LAYOUT);
        out.push(kid.len() as u8);
        out.extend_from_slice(kid);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        b64(&out)
    }

    /// Opens an item; fails unless it was sealed for exactly this owner, vault, ID and version.
    pub fn open_item(
        &self,
        o: Owner,
        item_id: &str,
        version: i64,
        sealed: &str,
    ) -> Result<ItemPlain, SyncCryptoError> {
        let (kid, nonce, ct) = split_item(sealed)?;
        let key = self
            .keys
            .get(&kid)
            .ok_or(SyncCryptoError::UnknownKid(kid.clone()))?;
        let plain = open(
            key,
            nonce.as_slice(),
            &ct,
            &item_aad(o, &self.vault_id, item_id, version, &kid),
        )
        .ok_or(SyncCryptoError::Open)?;
        serde_json::from_slice(&plain).map_err(|_| SyncCryptoError::Encoding("item JSON"))
    }

    /// New header for a new sync password (same data keys, items untouched): new salt and
    /// parameters, password slots replaced, recovery slots kept.
    pub fn change_password<R: RngCore + CryptoRng>(
        &self,
        rng: &mut R,
        o: Owner,
        h: &VaultHeader,
        new_password: &str,
        kdf: Kdf,
    ) -> Result<VaultHeader, SyncCryptoError> {
        check_password(new_password)?;
        kdf.check()?;
        let wrap = password_wrap_key(&kdf, new_password)?;
        let mut out = h.clone();
        out.kdf = kdf;
        for entry in &mut out.keys {
            let key = self
                .keys
                .get(&entry.kid)
                .ok_or(SyncCryptoError::UnknownKid(entry.kid.clone()))?;
            entry.slots.retain(|s| s.kind != "password");
            entry.slots.insert(
                0,
                make_slot(rng, o, &h.vault_id, "password", &entry.kid, &wrap, key),
            );
        }
        Ok(out)
    }

    /// A new recovery code (replacing any old one); returns the header and the code to show once.
    pub fn new_recovery<R: RngCore + CryptoRng>(
        &self,
        rng: &mut R,
        o: Owner,
        h: &VaultHeader,
    ) -> Result<(VaultHeader, RecoveryCode), SyncCryptoError> {
        let code = RecoveryCode::random(rng);
        let wrap = code.wrap_key(&h.vault_id)?;
        let mut out = h.clone();
        for entry in &mut out.keys {
            let key = self
                .keys
                .get(&entry.kid)
                .ok_or(SyncCryptoError::UnknownKid(entry.kid.clone()))?;
            entry.slots.retain(|s| s.kind != "recovery");
            entry.slots.push(make_slot(
                rng,
                o,
                &h.vault_id,
                "recovery",
                &entry.kid,
                &wrap,
                key,
            ));
        }
        Ok((out, code))
    }

    /// Starts a data key rotation: adds `udk-<n+1>` as the current key (wrapped under the password
    /// typed now, and the recovery code when given), marks the others `previous`, and seals the ID
    /// secret under it. Items are then re-sealed one by one; [`Unlocked::finish_rotation`] drops the
    /// previous keys once none is left.
    pub fn rotate<R: RngCore + CryptoRng>(
        &self,
        rng: &mut R,
        o: Owner,
        h: &VaultHeader,
        password: &str,
        recovery: Option<&RecoveryCode>,
    ) -> Result<(VaultHeader, Unlocked), SyncCryptoError> {
        // The password must open this header (a lost device's remembered key must not be enough).
        unlock_password(o, h, password)?;
        let kid = next_kid(h);
        let mut dk = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(dk.as_mut());
        let wrap = password_wrap_key(&h.kdf, password)?;
        let mut slots = vec![make_slot(rng, o, &h.vault_id, "password", &kid, &wrap, &dk)];
        if let Some(code) = recovery {
            let rw = code.wrap_key(&h.vault_id)?;
            slots.push(make_slot(rng, o, &h.vault_id, "recovery", &kid, &rw, &dk));
        }
        let mut out = h.clone();
        for e in &mut out.keys {
            e.status = "previous".into();
        }
        out.keys.push(DataKeyEntry {
            kid: kid.clone(),
            status: "current".into(),
            check: check_of(&dk),
            slots,
        });
        let (n, ct) = seal(
            rng,
            &dk,
            self.id_secret.as_ref(),
            &ids_aad(o, &h.vault_id, &kid),
        );
        out.ids = SealedIds {
            kid: kid.clone(),
            nonce: b64(&n),
            ct: b64(&ct),
        };
        let mut next = self.clone();
        next.keys.insert(kid.clone(), dk);
        next.current = kid;
        Ok((out, next))
    }

    /// Drops every `previous` key from the header (call once no item uses one).
    pub fn finish_rotation(&self, h: &VaultHeader) -> (VaultHeader, Unlocked) {
        let mut out = h.clone();
        out.keys.retain(|k| k.status == "current");
        let mut next = self.clone();
        let keep: Vec<String> = out.keys.iter().map(|k| k.kid.clone()).collect();
        next.keys.retain(|k, _| keep.contains(k));
        (out, next)
    }

    /// The `kid` an item was sealed with, without opening it.
    pub fn kid_of(sealed: &str) -> Result<String, SyncCryptoError> {
        Ok(split_item(sealed)?.0)
    }

    pub fn to_remembered(&self) -> Remembered {
        Remembered {
            format: FORMAT.into(),
            vault_id: self.vault_id.clone(),
            current: self.current.clone(),
            keys: self
                .keys
                .iter()
                .map(|(k, v)| (k.clone(), b64(v.as_ref())))
                .collect(),
            id_secret: b64(self.id_secret.as_ref()),
        }
    }

    pub fn from_remembered(r: &Remembered) -> Result<Unlocked, SyncCryptoError> {
        if r.format != FORMAT {
            return Err(SyncCryptoError::Format(r.format.clone()));
        }
        let mut keys = BTreeMap::new();
        for (k, v) in &r.keys {
            let b = Zeroizing::new(unb64(v).ok_or(SyncCryptoError::Encoding("remembered key"))?);
            keys.insert(
                k.clone(),
                to_key(&b).ok_or(SyncCryptoError::Encoding("remembered key"))?,
            );
        }
        let ids =
            Zeroizing::new(unb64(&r.id_secret).ok_or(SyncCryptoError::Encoding("remembered ids"))?);
        let id_secret = to_key(&ids).ok_or(SyncCryptoError::Encoding("remembered ids"))?;
        if !keys.contains_key(&r.current) {
            return Err(SyncCryptoError::UnknownKid(r.current.clone()));
        }
        Ok(Unlocked {
            vault_id: r.vault_id.clone(),
            current: r.current.clone(),
            keys,
            id_secret,
        })
    }
}

fn split_item(sealed: &str) -> Result<(String, Vec<u8>, Vec<u8>), SyncCryptoError> {
    let raw = unb64(sealed).ok_or(SyncCryptoError::Encoding("item base64"))?;
    if raw.len() < 2 || raw[0] != ITEM_LAYOUT {
        return Err(SyncCryptoError::Encoding("item layout"));
    }
    let klen = raw[1] as usize;
    if raw.len() < 2 + klen + 24 + 16 {
        return Err(SyncCryptoError::Encoding("item too short"));
    }
    let kid = std::str::from_utf8(&raw[2..2 + klen])
        .map_err(|_| SyncCryptoError::Encoding("item kid"))?
        .to_string();
    let nonce = raw[2 + klen..2 + klen + 24].to_vec();
    let ct = raw[2 + klen + 24..].to_vec();
    Ok((kid, nonce, ct))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::StdRng;
    use rand::SeedableRng;
    use serde_json::json;

    fn owner() -> Owner {
        Owner {
            tenant: Uuid::from_u128(1),
            user: Uuid::from_u128(2),
        }
    }

    /// Small parameters below the floor are refused, so tests use the floor itself.
    fn kdf(rng: &mut StdRng) -> Kdf {
        Kdf::new(rng, KDF_MIN_MEMORY_KIB, 3, 1)
    }

    fn nv(
        rng: &mut StdRng,
        o: Owner,
        pw: &str,
        rec: bool,
    ) -> Result<(VaultHeader, Unlocked, Option<RecoveryCode>), SyncCryptoError> {
        let k = kdf(rng);
        new_vault(rng, o, pw, k, rec)
    }

    fn item(v: serde_json::Value) -> ItemPlain {
        ItemPlain {
            provider: "git.credentials@1".into(),
            key: "https://gitlab.example/alice".into(),
            value: v,
            value_by_platform: Default::default(),
            platforms: vec![],
            modified_at: "2026-12-05T08:00:00Z".into(),
            device: "dev-a".into(),
            deleted: false,
            history: vec![],
        }
    }

    #[test]
    fn round_trip_password_recovery_change_and_rotation() {
        let mut rng = StdRng::seed_from_u64(7);
        let o = owner();
        let k = kdf(&mut rng);
        let (h, u, code) = new_vault(&mut rng, o, "correct horse battery", k, true).unwrap();
        let code = code.unwrap();
        assert_eq!(code.display().len(), 26 + 6);
        assert_eq!(
            RecoveryCode::parse(&code.display().to_lowercase()).unwrap(),
            code
        );

        let id = u.item_id("git.credentials@1", "https://gitlab.example/alice");
        let sealed = u.seal_item(&mut rng, o, &id, 1, &item(json!({"secret": "glpat-1"})));
        // Another device opens the header with the password and reads the item.
        let u2 = unlock_password(o, &h, "correct horse battery").unwrap();
        assert_eq!(
            u2.open_item(o, &id, 1, &sealed).unwrap().value["secret"],
            "glpat-1"
        );
        assert_eq!(
            u2.item_id("git.credentials@1", "https://gitlab.example/alice"),
            id
        );
        // Wrong password, wrong version, other user, other item: nothing opens.
        assert_eq!(
            unlock_password(o, &h, "wrong password!!").unwrap_err(),
            SyncCryptoError::WrongSecret
        );
        assert!(u2.open_item(o, &id, 2, &sealed).is_err());
        let other = Owner {
            user: Uuid::from_u128(3),
            ..o
        };
        assert!(u2.open_item(other, &id, 1, &sealed).is_err());
        assert!(u2.open_item(o, &"0".repeat(64), 1, &sealed).is_err());
        // Recovery code opens it too.
        let u3 = unlock_recovery(o, &h, &code).unwrap();
        assert!(u3.open_item(o, &id, 1, &sealed).is_ok());

        // Password change keeps the data, and a device with the remembered key accepts the header.
        let k2 = kdf(&mut rng);
        let h2 = u
            .change_password(&mut rng, o, &h, "a brand new sync password", k2)
            .unwrap();
        assert!(unlock_password(o, &h2, "correct horse battery").is_err());
        let u4 = unlock_password(o, &h2, "a brand new sync password").unwrap();
        assert!(u4.open_item(o, &id, 1, &sealed).is_ok());
        let remembered = Unlocked::from_remembered(&u.to_remembered()).unwrap();
        assert!(remembered.accept(o, &h2).is_ok());
        // The recovery code still opens it; a new code replaces the old one.
        assert!(unlock_recovery(o, &h2, &code).is_ok());
        let (h3, code2) = u4.new_recovery(&mut rng, o, &h2).unwrap();
        assert!(unlock_recovery(o, &h3, &code2).is_ok());
        assert!(unlock_recovery(o, &h3, &code).is_err());

        // Rotation: new current key, old items still open, new items use udk-2, IDs unchanged.
        let (h4, u5) = u4
            .rotate(&mut rng, o, &h3, "a brand new sync password", Some(&code2))
            .unwrap();
        assert_eq!(u5.current, "udk-2");
        assert!(u5.open_item(o, &id, 1, &sealed).is_ok());
        let sealed2 = u5.seal_item(&mut rng, o, &id, 2, &item(json!({"secret": "glpat-2"})));
        assert_eq!(Unlocked::kid_of(&sealed2).unwrap(), "udk-2");
        assert_eq!(
            u5.item_id("git.credentials@1", "https://gitlab.example/alice"),
            id
        );
        // A key remembered before the rotation (a lost device) no longer opens the vault: the
        // person types the password on each device after a rotation.
        assert!(remembered.accept(o, &h4).is_err());
        assert!(remembered.open_item(o, &id, 2, &sealed2).is_err());
        let (h5, u6) = u5.finish_rotation(&h4);
        assert_eq!(h5.keys.len(), 1);
        assert!(u6.open_item(o, &id, 1, &sealed).is_err());
        assert!(unlock_password(o, &h5, "a brand new sync password").is_ok());
        assert!(unlock_recovery(o, &h5, &code2).is_ok());
    }

    #[test]
    fn a_replaced_vault_is_refused_with_a_remembered_key() {
        let mut rng = StdRng::seed_from_u64(9);
        let o = owner();
        let (h, u, _) = nv(&mut rng, o, "first password here", false).unwrap();
        let (forged, _, _) = nv(&mut rng, o, "server knows this one", false).unwrap();
        assert_eq!(
            u.accept(o, &forged).unwrap_err(),
            SyncCryptoError::KeyMismatch
        );
        // Same vault ID but another key: still refused.
        let mut swapped = forged.clone();
        swapped.vault_id = h.vault_id.clone();
        assert!(u.accept(o, &swapped).is_err());
    }

    #[test]
    fn weak_parameters_and_short_passwords_are_refused() {
        let mut rng = StdRng::seed_from_u64(3);
        let o = owner();
        assert_eq!(
            nv(&mut rng, o, "short", false).unwrap_err(),
            SyncCryptoError::ShortPassword
        );
        let (mut h, _, _) = nv(&mut rng, o, "long enough password", false).unwrap();
        h.kdf.m_kib = 1024;
        assert_eq!(
            unlock_password(o, &h, "long enough password").unwrap_err(),
            SyncCryptoError::KdfParams
        );
        h.kdf.m_kib = KDF_MIN_MEMORY_KIB;
        h.kdf.t = 1;
        assert!(unlock_password(o, &h, "long enough password").is_err());
    }

    #[test]
    fn recovery_codes_parse_only_when_whole() {
        let c = RecoveryCode::from_bytes([0xAB; 16]);
        let s = c.display();
        assert!(RecoveryCode::parse(&s.replace('-', " ")).is_some());
        assert!(RecoveryCode::parse(&s[..s.len() - 1]).is_none());
        assert!(RecoveryCode::parse(&format!("{s}A")).is_none());
    }
}
