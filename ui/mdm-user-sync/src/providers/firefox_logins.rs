// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Saved Firefox logins, `firefox.logins@1` (docs/design/user-settings-sync.md, "Firefox
//! logins"). Off unless the policy's `providers` list names it.
//!
//! Firefox keeps each login's user name and password in `logins.json`, encrypted under a key
//! held in `key4.db` (NSS). That key is itself encrypted under the profile's **primary password**
//! (an empty one when the person never set it): PBES2 with PBKDF2-HMAC-SHA256 and AES-256-CBC,
//! or in older profiles NSS's SHA-1 and 3DES-CBC scheme. The provider opens the key in Rust,
//! decrypts the logins it reads and encrypts the ones it writes under this profile's own key
//! (3DES-CBC or AES-256-CBC, whichever the profile's logins use), without the NSS libraries.
//! A primary password is typed once per run (`mydm-sync sync --firefox-password`) and kept in
//! memory only. `key4.db` is only read, never written.
//!
//! One item per login, keyed `firefox|<profile>|<origin>|form:<action>|<user>` (or
//! `realm:<HTTP realm>`); `logins.json` is written only while Firefox is closed and the old file
//! is kept as `logins.json.mydm-bak`. Breach alerts, "never save" exceptions and the primary
//! password itself are never synced.

use super::apps::{running, Env};
use super::{firefox, profiles};
use super::{Context, Entry, Provider};
use aes::cipher::{generic_array::GenericArray, BlockDecrypt, BlockEncrypt, KeyInit};
use anyhow::{anyhow, bail, Context as _, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use hmac::{Hmac, Mac};
use mdm_core::user_sync::merge::Rule;
use mdm_core::user_sync::ItemPlain;
use rand::RngCore;
use serde_json::{json, Map, Value};
use sha1::{Digest, Sha1};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use zeroize::Zeroizing;

pub const NAME: &str = "firefox.logins@1";

/// The primary password typed for this run, kept in memory only.
static PRIMARY: Mutex<Option<Zeroizing<String>>> = Mutex::new(None);

/// Keeps the Firefox primary password for this run.
pub fn set_primary_password(pw: Zeroizing<String>) {
    *PRIMARY.lock().unwrap_or_else(|e| e.into_inner()) = Some(pw);
}

fn primary_password() -> Zeroizing<String> {
    PRIMARY
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------------------------
// DER, only as far as NSS's structures need it.

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Der {
    Seq(Vec<Der>),
    Oct(Vec<u8>),
    Int(Vec<u8>),
    Oid(Vec<u8>),
    Null,
    Other(u8, Vec<u8>),
}

fn der_parse(b: &[u8], depth: u8) -> Result<(Der, &[u8])> {
    if depth > 8 {
        bail!("DER nested too deep");
    }
    let (&tag, rest) = b.split_first().context("DER: no tag")?;
    let (&l0, mut rest) = rest.split_first().context("DER: no length")?;
    let len = if l0 < 0x80 {
        l0 as usize
    } else {
        let n = (l0 & 0x7f) as usize;
        if n == 0 || n > 3 || rest.len() < n {
            bail!("DER: bad length");
        }
        let mut v = 0usize;
        for &x in &rest[..n] {
            v = (v << 8) | x as usize;
        }
        rest = &rest[n..];
        v
    };
    if rest.len() < len {
        bail!("DER: short value");
    }
    let (body, after) = rest.split_at(len);
    let v = match tag {
        0x30 => {
            let mut items = vec![];
            let mut b = body;
            while !b.is_empty() {
                let (d, r) = der_parse(b, depth + 1)?;
                items.push(d);
                b = r;
            }
            Der::Seq(items)
        }
        0x04 => Der::Oct(body.to_vec()),
        0x02 => Der::Int(body.to_vec()),
        0x06 => Der::Oid(body.to_vec()),
        0x05 => Der::Null,
        t => Der::Other(t, body.to_vec()),
    };
    Ok((v, after))
}

pub(crate) fn der_decode(b: &[u8]) -> Result<Der> {
    let (d, rest) = der_parse(b, 0)?;
    if !rest.is_empty() {
        bail!("DER: trailing bytes");
    }
    Ok(d)
}

pub(crate) fn der_encode(d: &Der) -> Vec<u8> {
    let (tag, body) = match d {
        Der::Seq(items) => (0x30, items.iter().flat_map(der_encode).collect()),
        Der::Oct(b) => (0x04, b.clone()),
        Der::Int(b) => (0x02, b.clone()),
        Der::Oid(b) => (0x06, b.clone()),
        Der::Null => (0x05, vec![]),
        Der::Other(t, b) => (*t, b.clone()),
    };
    let mut out = vec![tag];
    let n = body.len();
    if n < 0x80 {
        out.push(n as u8);
    } else if n < 0x100 {
        out.extend([0x81, n as u8]);
    } else if n < 0x10000 {
        out.extend([0x82, (n >> 8) as u8, n as u8]);
    } else {
        out.extend([0x83, (n >> 16) as u8, (n >> 8) as u8, n as u8]);
    }
    out.extend(body);
    out
}

fn seq(d: &Der) -> Result<&[Der]> {
    match d {
        Der::Seq(v) => Ok(v),
        _ => bail!("DER: sequence expected"),
    }
}
fn oct(d: &Der) -> Result<&[u8]> {
    match d {
        Der::Oct(v) => Ok(v),
        _ => bail!("DER: octet string expected"),
    }
}
fn oid(d: &Der) -> Result<&[u8]> {
    match d {
        Der::Oid(v) => Ok(v),
        _ => bail!("DER: object identifier expected"),
    }
}
fn int(d: &Der) -> Result<u64> {
    match d {
        Der::Int(v) if !v.is_empty() && v.len() <= 8 && v[0] & 0x80 == 0 => {
            Ok(v.iter().fold(0u64, |a, &x| (a << 8) | x as u64))
        }
        _ => bail!("DER: small positive integer expected"),
    }
}

/// 1.2.840.113549.1.5.13
const OID_PBES2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d];
/// 1.2.840.113549.1.5.12
const OID_PBKDF2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0c];
/// 1.2.840.113549.2.7
const OID_HMAC_SHA1: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x07];
/// 1.2.840.113549.2.9
const OID_HMAC_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x09];
/// 2.16.840.1.101.3.4.1.42
const OID_AES256_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a];
/// 1.2.840.113549.1.12.5.1.3 (pbeWithSha1AndTripleDES-CBC)
const OID_PBE_SHA1_3DES: &[u8] = &[
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x05, 0x01, 0x03,
];
/// 1.2.840.113549.3.7
const OID_DES_EDE3_CBC: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x03, 0x07];

/// NSS's fixed ID of the logins key (CKA_ID).
pub const DEFAULT_KEY_ID: [u8; 16] = [0xf8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

/// Most PBKDF2 rounds accepted from `key4.db` (Firefox uses 10,000; 1 without a password).
const MAX_ROUNDS: u64 = 10_000_000;

// ---------------------------------------------------------------------------------------------
// CBC over AES-256 and 3DES with PKCS#7 padding.

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Cipher {
    TripleDes,
    Aes256,
}

impl Cipher {
    fn block(self) -> usize {
        match self {
            Cipher::TripleDes => 8,
            Cipher::Aes256 => 16,
        }
    }
    fn key_len(self) -> usize {
        match self {
            Cipher::TripleDes => 24,
            Cipher::Aes256 => 32,
        }
    }
    fn oid(self) -> &'static [u8] {
        match self {
            Cipher::TripleDes => OID_DES_EDE3_CBC,
            Cipher::Aes256 => OID_AES256_CBC,
        }
    }
}

fn cbc_decrypt(c: Cipher, key: &[u8], iv: &[u8], data: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let n = c.block();
    if key.len() < c.key_len() || iv.len() != n || data.is_empty() || !data.len().is_multiple_of(n)
    {
        bail!("encrypted value has the wrong size");
    }
    let key = &key[..c.key_len()];
    let mut out = Zeroizing::new(data.to_vec());
    let mut prev = iv.to_vec();
    for chunk in out.chunks_mut(n) {
        let ct = chunk.to_vec();
        match c {
            Cipher::Aes256 => aes::Aes256::new_from_slice(key)
                .map_err(|_| anyhow!("bad key"))?
                .decrypt_block(GenericArray::from_mut_slice(chunk)),
            Cipher::TripleDes => des::TdesEde3::new_from_slice(key)
                .map_err(|_| anyhow!("bad key"))?
                .decrypt_block(GenericArray::from_mut_slice(chunk)),
        }
        for (x, p) in chunk.iter_mut().zip(&prev) {
            *x ^= p;
        }
        prev = ct;
    }
    let pad = *out.last().unwrap_or(&0) as usize;
    if pad == 0 || pad > n || out[out.len() - pad..].iter().any(|&x| x as usize != pad) {
        bail!("wrong key or damaged value");
    }
    let keep = out.len() - pad;
    out.truncate(keep);
    Ok(out)
}

fn cbc_encrypt(c: Cipher, key: &[u8], iv: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    let n = c.block();
    if key.len() < c.key_len() || iv.len() != n {
        bail!("bad key or IV");
    }
    let key = &key[..c.key_len()];
    let pad = n - data.len() % n;
    let mut out = data.to_vec();
    out.extend(std::iter::repeat_n(pad as u8, pad));
    let mut prev = iv.to_vec();
    for chunk in out.chunks_mut(n) {
        for (x, p) in chunk.iter_mut().zip(&prev) {
            *x ^= p;
        }
        match c {
            Cipher::Aes256 => aes::Aes256::new_from_slice(key)
                .map_err(|_| anyhow!("bad key"))?
                .encrypt_block(GenericArray::from_mut_slice(chunk)),
            Cipher::TripleDes => des::TdesEde3::new_from_slice(key)
                .map_err(|_| anyhow!("bad key"))?
                .encrypt_block(GenericArray::from_mut_slice(chunk)),
        }
        prev = chunk.to_vec();
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// key4.db: password-based encryption of the check value and the logins key.

fn hmac_sha1(key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let mut m = <Hmac<Sha1> as Mac>::new_from_slice(key).expect("HMAC takes any key");
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().to_vec()
}

/// Decrypts one of `key4.db`'s password-encrypted values.
pub(crate) fn pbe_decrypt(der: &[u8], global_salt: &[u8], pw: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let top = der_decode(der)?;
    let top = seq(&top)?;
    let (alg, ct) = match top {
        [alg, ct] => (seq(alg)?, oct(ct)?),
        _ => bail!("unknown key4.db value"),
    };
    let scheme = oid(alg.first().context("no algorithm")?)?;
    let params = seq(alg.get(1).context("no parameters")?)?;
    // SHA-1 of the global salt and the primary password: the PBE password of both schemes.
    let hp = Zeroizing::new(
        Sha1::new()
            .chain_update(global_salt)
            .chain_update(pw)
            .finalize()
            .to_vec(),
    );
    if scheme == OID_PBES2 {
        let (kdf, enc) = match params {
            [kdf, enc] => (seq(kdf)?, seq(enc)?),
            _ => bail!("unknown PBES2 parameters"),
        };
        if oid(kdf.first().context("no KDF")?)? != OID_PBKDF2 {
            bail!("unknown key derivation in key4.db");
        }
        let p = seq(kdf.get(1).context("no KDF parameters")?)?;
        let salt = oct(p.first().context("no salt")?)?;
        let rounds = int(p.get(1).context("no round count")?)?;
        if rounds == 0 || rounds > MAX_ROUNDS {
            bail!("unexpected round count in key4.db");
        }
        let mut prf = OID_HMAC_SHA1;
        for x in &p[2..] {
            if let Der::Seq(s) = x {
                prf = oid(s.first().context("no PRF")?)?;
            }
        }
        if oid(enc.first().context("no cipher")?)? != OID_AES256_CBC {
            bail!("unknown cipher in key4.db");
        }
        let iv = oct(enc.get(1).context("no IV")?)?;
        // NSS stores a 14-byte IV and prepends the DER header of an OCTET STRING of 14.
        let iv: Vec<u8> = match iv.len() {
            14 => [&[0x04u8, 0x0e][..], iv].concat(),
            16 => iv.to_vec(),
            _ => bail!("unexpected IV in key4.db"),
        };
        let mut key = Zeroizing::new([0u8; 32]);
        match prf {
            OID_HMAC_SHA256 => {
                pbkdf2::pbkdf2_hmac::<sha2::Sha256>(&hp, salt, rounds as u32, &mut *key)
            }
            OID_HMAC_SHA1 => pbkdf2::pbkdf2_hmac::<Sha1>(&hp, salt, rounds as u32, &mut *key),
            _ => bail!("unknown PRF in key4.db"),
        }
        cbc_decrypt(Cipher::Aes256, &*key, &iv, ct)
    } else if scheme == OID_PBE_SHA1_3DES {
        let salt = oct(params.first().context("no salt")?)?;
        let mut pes = salt.to_vec();
        pes.resize(pes.len().max(20), 0);
        let chp = Sha1::new().chain_update(&*hp).chain_update(salt).finalize();
        let k1 = hmac_sha1(&chp, &[&pes, salt]);
        let tk = hmac_sha1(&chp, &[&pes]);
        let k2 = hmac_sha1(&chp, &[&tk, salt]);
        let k = Zeroizing::new([k1, k2].concat());
        cbc_decrypt(Cipher::TripleDes, &k[..24], &k[32..40], ct)
    } else {
        bail!("unknown encryption in key4.db")
    }
}

/// Encrypts with PBES2 the way current NSS does (used to build test profiles).
#[cfg(test)]
pub(crate) fn pbe_encrypt(plain: &[u8], global_salt: &[u8], pw: &[u8], rounds: u32) -> Vec<u8> {
    let hp = Sha1::new()
        .chain_update(global_salt)
        .chain_update(pw)
        .finalize();
    let mut salt = [0u8; 32];
    let mut iv14 = [0u8; 14];
    rand::thread_rng().fill_bytes(&mut salt);
    rand::thread_rng().fill_bytes(&mut iv14);
    let mut key = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<sha2::Sha256>(&hp, &salt, rounds, &mut key);
    let iv = [&[0x04u8, 0x0e][..], &iv14].concat();
    let ct = cbc_encrypt(Cipher::Aes256, &key, &iv, plain).unwrap();
    der_encode(&Der::Seq(vec![
        Der::Seq(vec![
            Der::Oid(OID_PBES2.to_vec()),
            Der::Seq(vec![
                Der::Seq(vec![
                    Der::Oid(OID_PBKDF2.to_vec()),
                    Der::Seq(vec![
                        Der::Oct(salt.to_vec()),
                        Der::Int(vec![(rounds >> 8) as u8, rounds as u8]),
                        Der::Int(vec![32]),
                        Der::Seq(vec![Der::Oid(OID_HMAC_SHA256.to_vec())]),
                    ]),
                ]),
                Der::Seq(vec![
                    Der::Oid(OID_AES256_CBC.to_vec()),
                    Der::Oct(iv14.to_vec()),
                ]),
            ]),
        ]),
        Der::Oct(ct),
    ]))
}

/// Why the logins key can't be opened.
#[derive(Debug, PartialEq)]
pub enum KeyError {
    /// The profile has a primary password and none (or a wrong one) was given.
    Locked,
    /// No `key4.db`, or no key in it yet (Firefox makes it when the first login is saved).
    NoKey,
}

impl std::fmt::Display for KeyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KeyError::Locked => f.write_str(
                "Firefox's saved logins are locked by a primary password: sync with --firefox-password",
            ),
            KeyError::NoKey => f.write_str(
                "Firefox has no key for saved logins in this profile yet: save one login in Firefox first",
            ),
        }
    }
}
impl std::error::Error for KeyError {}

/// The profile's login keys by CKA_ID.
pub struct Keys(BTreeMap<Vec<u8>, Zeroizing<Vec<u8>>>);

impl Keys {
    fn get(&self, id: &[u8]) -> Option<&[u8]> {
        self.0.get(id).map(|k| k.as_slice())
    }
}

/// Opens the logins keys of `key4.db` (read only) with the primary password (empty if none).
pub fn open_keys(key4: &Path, pw: &[u8]) -> Result<Keys> {
    if !key4.is_file() {
        return Err(KeyError::NoKey.into());
    }
    let c = rusqlite::Connection::open_with_flags(
        key4,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .context("opening key4.db")?;
    c.busy_timeout(std::time::Duration::from_secs(2))?;
    let (salt, check): (Vec<u8>, Vec<u8>) = c
        .query_row(
            "SELECT item1, item2 FROM metadata WHERE id = 'password'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(|_| KeyError::NoKey)?;
    match pbe_decrypt(&check, &salt, pw) {
        Ok(v) if v.starts_with(b"password-check") => {}
        _ => return Err(KeyError::Locked.into()),
    }
    let mut keys = BTreeMap::new();
    let mut st = c.prepare("SELECT a11, a102 FROM nssPrivate")?;
    let rows = st.query_map([], |r| {
        Ok((
            r.get::<_, Option<Vec<u8>>>(0)?,
            r.get::<_, Option<Vec<u8>>>(1)?,
        ))
    })?;
    for row in rows {
        let (Some(a11), Some(id)) = row? else {
            continue;
        };
        if let Ok(k) = pbe_decrypt(&a11, &salt, pw) {
            if k.len() >= 24 {
                keys.insert(id, k);
            }
        }
    }
    if keys.is_empty() {
        return Err(KeyError::NoKey.into());
    }
    Ok(Keys(keys))
}

/// Builds a `key4.db` holding one logins key (tests).
#[cfg(test)]
pub(crate) fn make_key4(path: &Path, pw: &str, key: &[u8]) {
    let c = rusqlite::Connection::open(path).unwrap();
    c.execute_batch(
        "CREATE TABLE metadata (id PRIMARY KEY UNIQUE ON CONFLICT REPLACE, item1, item2);
         CREATE TABLE nssPrivate (id PRIMARY KEY UNIQUE ON CONFLICT ABORT, a11, a102);",
    )
    .unwrap();
    let salt = [7u8; 20];
    let check = pbe_encrypt(b"password-check", &salt, pw.as_bytes(), 1000);
    c.execute(
        "INSERT INTO metadata (id, item1, item2) VALUES ('password', ?1, ?2)",
        rusqlite::params![&salt[..], check],
    )
    .unwrap();
    let wrapped = pbe_encrypt(key, &salt, pw.as_bytes(), 1000);
    c.execute(
        "INSERT INTO nssPrivate (id, a11, a102) VALUES (1, ?1, ?2)",
        rusqlite::params![wrapped, &DEFAULT_KEY_ID[..]],
    )
    .unwrap();
}

// ---------------------------------------------------------------------------------------------
// The fields of logins.json.

/// Decrypts one `encryptedUsername` / `encryptedPassword` value. Also returns the key ID and
/// cipher, so new values can be written the same way.
pub fn decrypt_field(keys: &Keys, b64: &str) -> Result<(Zeroizing<String>, Vec<u8>, Cipher)> {
    let raw = B64.decode(b64.trim()).context("not base64")?;
    let d = der_decode(&raw)?;
    let (id, alg, ct) = match seq(&d)? {
        [id, alg, ct] => (oct(id)?, seq(alg)?, oct(ct)?),
        _ => bail!("unknown login encryption"),
    };
    let cipher = match oid(alg.first().context("no cipher")?)? {
        x if x == OID_DES_EDE3_CBC => Cipher::TripleDes,
        x if x == OID_AES256_CBC => Cipher::Aes256,
        _ => bail!("unknown login cipher"),
    };
    let iv = oct(alg.get(1).context("no IV")?)?;
    let key = keys
        .get(id)
        .context("login encrypted under a key this profile lacks")?;
    let plain = cbc_decrypt(cipher, key, iv, ct)?;
    let s = String::from_utf8(plain.to_vec()).context("login isn't text")?;
    Ok((Zeroizing::new(s), id.to_vec(), cipher))
}

/// Encrypts a login field under the given key.
pub fn encrypt_field(keys: &Keys, id: &[u8], cipher: Cipher, plain: &str) -> Result<String> {
    let key = keys.get(id).context("no such key")?;
    let mut iv = vec![0u8; cipher.block()];
    rand::thread_rng().fill_bytes(&mut iv);
    let ct = cbc_encrypt(cipher, key, &iv, plain.as_bytes())?;
    let d = Der::Seq(vec![
        Der::Oct(id.to_vec()),
        Der::Seq(vec![Der::Oid(cipher.oid().to_vec()), Der::Oct(iv)]),
        Der::Oct(ct),
    ]);
    Ok(B64.encode(der_encode(&d)))
}

/// The key ID and cipher new values get: what the profile's logins already use, else the
/// default key with the cipher its length calls for.
fn write_format(keys: &Keys, logins: &[Value]) -> Result<(Vec<u8>, Cipher)> {
    for l in logins {
        if let Some(Ok((_, id, c))) = l["encryptedPassword"]
            .as_str()
            .map(|p| decrypt_field(keys, p))
        {
            return Ok((id, c));
        }
    }
    let (id, key) = keys
        .0
        .get_key_value(&DEFAULT_KEY_ID[..])
        .or_else(|| keys.0.iter().next())
        .context("no logins key")?;
    let c = if key.len() >= 32 {
        Cipher::Aes256
    } else {
        Cipher::TripleDes
    };
    Ok((id.clone(), c))
}

/// A login's key inside its profile: `<origin>|form:<action>|<user>` or
/// `<origin>|realm:<realm>|<user>` (the item key is `firefox|<profile>|` and this).
pub fn key_of(origin: &str, form_action: Option<&str>, realm: Option<&str>, user: &str) -> String {
    let scope = match (realm, form_action) {
        (Some(r), _) => format!("realm:{r}"),
        (None, a) => format!("form:{}", a.unwrap_or("")),
    };
    format!("{origin}|{scope}|{user}")
}

fn str_of(v: &Value, k: &str) -> Option<String> {
    v.get(k).and_then(Value::as_str).map(str::to_string)
}

/// A login worth syncing: an `https://` or `http://` origin (never `chrome://` or extensions).
fn syncable_origin(o: &str) -> bool {
    (o.starts_with("https://") || o.starts_with("http://")) && o.len() <= 2048
}

/// Every login of a `logins.json`, decrypted: (key, value).
pub fn entries(keys: &Keys, doc: &Value) -> Vec<(String, Value)> {
    let mut out = vec![];
    for l in doc["logins"].as_array().into_iter().flatten() {
        let Some(origin) = str_of(l, "hostname").filter(|o| syncable_origin(o)) else {
            continue;
        };
        let (Some(u), Some(p)) = (
            l["encryptedUsername"].as_str(),
            l["encryptedPassword"].as_str(),
        ) else {
            continue;
        };
        let (Ok((user, ..)), Ok((pass, ..))) = (decrypt_field(keys, u), decrypt_field(keys, p))
        else {
            continue;
        };
        let action = str_of(l, "formSubmitURL");
        let realm = str_of(l, "httpRealm");
        let key = key_of(&origin, action.as_deref(), realm.as_deref(), &user);
        out.push((
            key,
            json!({
                "origin": origin,
                "form_action": action,
                "http_realm": realm,
                "username_field": str_of(l, "usernameField").unwrap_or_default(),
                "password_field": str_of(l, "passwordField").unwrap_or_default(),
                "username": user.as_str(),
                "password": pass.as_str(),
                "changed": l["timePasswordChanged"].as_i64().unwrap_or(0),
            }),
        ));
    }
    out
}

fn same_login(l: &Value, key: &str, keys: &Keys) -> bool {
    let Some(origin) = str_of(l, "hostname") else {
        return false;
    };
    let Some(Ok((user, ..))) = l["encryptedUsername"]
        .as_str()
        .map(|u| decrypt_field(keys, u))
    else {
        return false;
    };
    key_of(
        &origin,
        str_of(l, "formSubmitURL").as_deref(),
        str_of(l, "httpRealm").as_deref(),
        &user,
    ) == key
}

fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

/// Adds or replaces the login `key` in a `logins.json` document.
pub fn put(keys: &Keys, doc: &mut Value, key: &str, v: &Value) -> Result<()> {
    let origin = str_of(v, "origin").context("no origin")?;
    if !syncable_origin(&origin) {
        bail!("not a website login");
    }
    let action = str_of(v, "form_action");
    let realm = str_of(v, "http_realm");
    if action.is_some() == realm.is_some() && realm.is_some() {
        bail!("a login is either a form or an HTTP realm");
    }
    let user = str_of(v, "username").unwrap_or_default();
    let pass = str_of(v, "password").context("no password")?;
    if key_of(&origin, action.as_deref(), realm.as_deref(), &user) != key {
        bail!("login doesn't match its key");
    }
    if !doc.is_object() {
        *doc = json!({"nextId": 1, "logins": [], "version": 3});
    }
    if !doc["logins"].is_array() {
        doc["logins"] = json!([]);
    }
    let logins = doc["logins"].as_array().cloned().unwrap_or_default();
    let (id, cipher) = write_format(keys, &logins)?;
    let enc_user = encrypt_field(keys, &id, cipher, &user)?;
    let enc_pass = encrypt_field(keys, &id, cipher, &pass)?;
    let now = now_ms();
    let list = doc["logins"].as_array_mut().expect("array");
    if let Some(l) = list.iter_mut().find(|l| same_login(l, key, keys)) {
        let old = l["encryptedPassword"]
            .as_str()
            .and_then(|p| decrypt_field(keys, p).ok())
            .map(|(p, ..)| p);
        if old.as_deref().map(|s| s.as_str()) != Some(pass.as_str()) {
            l["encryptedPassword"] = json!(enc_pass);
            l["timePasswordChanged"] = json!(now);
        }
        l["encryptedUsername"] = json!(enc_user);
        if let Some(f) = str_of(v, "username_field") {
            l["usernameField"] = json!(f);
        }
        if let Some(f) = str_of(v, "password_field") {
            l["passwordField"] = json!(f);
        }
        return Ok(());
    }
    let next = doc["nextId"].as_i64().unwrap_or(1).max(1);
    let changed = v["changed"].as_i64().filter(|&t| t > 0).unwrap_or(now);
    let mut l = Map::new();
    l.insert("id".into(), json!(next));
    l.insert("hostname".into(), json!(origin));
    l.insert("httpRealm".into(), json!(realm));
    l.insert("formSubmitURL".into(), json!(action));
    l.insert(
        "usernameField".into(),
        json!(str_of(v, "username_field").unwrap_or_default()),
    );
    l.insert(
        "passwordField".into(),
        json!(str_of(v, "password_field").unwrap_or_default()),
    );
    l.insert("encryptedUsername".into(), json!(enc_user));
    l.insert("encryptedPassword".into(), json!(enc_pass));
    l.insert(
        "guid".into(),
        json!(format!("{{{}}}", uuid::Uuid::new_v4())),
    );
    l.insert("encType".into(), json!(1));
    l.insert("timeCreated".into(), json!(now));
    l.insert("timeLastUsed".into(), json!(now));
    l.insert("timePasswordChanged".into(), json!(changed));
    l.insert("timesUsed".into(), json!(1));
    doc["logins"]
        .as_array_mut()
        .expect("array")
        .push(Value::Object(l));
    doc["nextId"] = json!(next + 1);
    Ok(())
}

/// Removes the login `key`; true when one was there.
pub fn remove(keys: &Keys, doc: &mut Value, key: &str) -> bool {
    let Some(list) = doc["logins"].as_array_mut() else {
        return false;
    };
    let before = list.len();
    list.retain(|l| !same_login(l, key, keys));
    list.len() != before
}

// ---------------------------------------------------------------------------------------------

pub struct FirefoxLogins {
    env: Env,
    /// The default profile's folder, for tests; else the profiles that sync here.
    profile: Option<PathBuf>,
}

impl FirefoxLogins {
    pub fn new(env: Env) -> FirefoxLogins {
        FirefoxLogins { env, profile: None }
    }

    #[cfg(test)]
    pub fn at(profile: PathBuf) -> FirefoxLogins {
        FirefoxLogins {
            env: Env::under(&profile),
            profile: Some(profile),
        }
    }

    /// The folder of a profile key here.
    fn dir(&self, cx: &Context, profile: &str) -> Option<PathBuf> {
        match (&self.profile, profile) {
            (Some(p), "default") => Some(p.clone()),
            (Some(_), _) => None,
            _ => profiles::dir_of(&self.env, cx, "firefox", profile),
        }
        .filter(|p| p.is_dir())
    }

    fn synced(&self, cx: &Context) -> Vec<(String, PathBuf)> {
        match &self.profile {
            Some(p) => vec![("default".into(), p.clone())],
            None => profiles::synced(&self.env, cx, "firefox"),
        }
    }

    fn keys(&self, profile: &Path) -> Result<Keys> {
        open_keys(&profile.join("key4.db"), primary_password().as_bytes())
    }

    fn load(profile: &Path) -> Result<Value> {
        let p = profile.join("logins.json");
        if !p.exists() {
            return Ok(Value::Null);
        }
        let text = std::fs::read_to_string(&p).context("reading logins.json")?;
        serde_json::from_str(&text).context("logins.json isn't JSON")
    }

    fn store(profile: &Path, doc: &Value) -> Result<()> {
        let p = profile.join("logins.json");
        if p.exists() {
            std::fs::copy(&p, profile.join("logins.json.mydm-bak"))?;
        }
        let tmp = profile.join("logins.json.mydm-tmp");
        std::fs::write(&tmp, serde_json::to_vec(doc)?)?;
        std::fs::rename(&tmp, &p)?;
        Ok(())
    }

    fn edit(
        &self,
        cx: &Context,
        profile: &str,
        f: impl FnOnce(&Keys, &mut Value) -> Result<bool>,
    ) -> Result<()> {
        let Some(profile) = self.dir(cx, profile) else {
            return Ok(());
        };
        let keys = self.keys(&profile)?;
        let mut doc = Self::load(&profile)?;
        if f(&keys, &mut doc)? {
            Self::store(&profile, &doc)?;
        }
        Ok(())
    }
}

/// (profile key, login key) of `firefox|<profile>|<login>`.
fn split(key: &str) -> Option<(&str, &str)> {
    match profiles::split_key(key)? {
        ("firefox", p, login) => Some((p, login)),
        _ => None,
    }
}

/// True when the policy's `providers` list names this provider (it is never on by default).
pub fn listed(setting: &Value) -> bool {
    setting["providers"]
        .as_array()
        .is_some_and(|a| a.iter().any(|x| x.as_str() == Some(NAME)))
}

impl Provider for FirefoxLogins {
    fn name(&self) -> &'static str {
        NAME
    }

    fn rule(&self, path: &str) -> Rule {
        if path.is_empty() || path == "/password" {
            Rule::Ask
        } else {
            Rule::NewerWins
        }
    }

    fn read(&self, cx: &mut Context) -> Result<Vec<Entry>> {
        let mut out = vec![];
        for (p, dir) in self.synced(cx) {
            let doc = Self::load(&dir)?;
            if doc["logins"].as_array().is_none_or(|a| a.is_empty()) {
                continue;
            }
            let keys = self.keys(&dir)?;
            out.extend(
                entries(&keys, &doc)
                    .into_iter()
                    .map(|(k, v)| Entry::new(format!("firefox|{p}|{k}"), v)),
            );
        }
        Ok(out)
    }

    fn write(&self, cx: &mut Context, item: &ItemPlain) -> Result<()> {
        let (profile, login) = split(&item.key).context("bad Firefox login key")?;
        self.edit(cx, profile, |keys, doc| {
            put(keys, doc, login, &item.value)?;
            Ok(true)
        })
    }

    fn delete(&self, cx: &mut Context, key: &str) -> Result<()> {
        let Some((profile, login)) = split(key) else {
            return Ok(());
        };
        self.edit(cx, profile, |keys, doc| Ok(remove(keys, doc, login)))
    }

    fn holds(&self, cx: &Context, key: &str) -> bool {
        split(key).is_some_and(|(p, _)| self.dir(cx, p).is_some() || profiles::removed(cx, p))
    }

    fn ready(&self, _key: &str) -> bool {
        self.profile.is_some() || !running(&firefox::process_names())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("mydm-fxlogins-{name}-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn der_round_trips_long_values() {
        let d = Der::Seq(vec![
            Der::Oct(vec![1; 300]),
            Der::Int(vec![0x27, 0x10]),
            Der::Null,
        ]);
        assert_eq!(der_decode(&der_encode(&d)).unwrap(), d);
        assert!(der_decode(&[0x30, 0x05, 0x04]).is_err());
    }

    #[test]
    fn cbc_round_trips_and_checks_padding() {
        for c in [Cipher::TripleDes, Cipher::Aes256] {
            let key = vec![3u8; c.key_len()];
            let iv = vec![9u8; c.block()];
            for n in [0, 1, 7, 8, 15, 16, 33] {
                let p = vec![b'x'; n];
                let ct = cbc_encrypt(c, &key, &iv, &p).unwrap();
                assert_eq!(cbc_decrypt(c, &key, &iv, &ct).unwrap().as_slice(), &p[..]);
            }
            let ct = cbc_encrypt(c, &key, &iv, b"secret").unwrap();
            let wrong = vec![4u8; c.key_len()];
            assert!(cbc_decrypt(c, &wrong, &iv, &ct)
                .map(|p| p.as_slice() != b"secret")
                .unwrap_or(true));
        }
    }

    /// AES-256-CBC against NIST SP 800-38A F.2.5 (first block, no padding check).
    #[test]
    fn aes_cbc_matches_nist() {
        let key = hex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4");
        let iv = hex("000102030405060708090a0b0c0d0e0f");
        let pt = hex("6bc1bee22e409f96e93d7e117393172a");
        let ct = cbc_encrypt(Cipher::Aes256, &key, &iv, &pt).unwrap();
        assert_eq!(&ct[..16], &hex("f58c4c04d6e5f1ba779eabfb5f7bfbd6")[..]);
    }

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn keys_open_only_with_the_primary_password() {
        let d = temp("keys");
        let k4 = d.join("key4.db");
        make_key4(&k4, "hunter2", &[5u8; 24]);
        assert!(open_keys(&k4, b"hunter2").is_ok());
        let e = open_keys(&k4, b"").err().unwrap();
        assert_eq!(e.downcast_ref::<KeyError>(), Some(&KeyError::Locked));
        let e = open_keys(&d.join("none.db"), b"").err().unwrap();
        assert_eq!(e.downcast_ref::<KeyError>(), Some(&KeyError::NoKey));
        std::fs::remove_dir_all(d).ok();
    }

    #[test]
    fn logins_round_trip_between_profiles_with_their_own_keys() {
        // Device A: 3DES key, no primary password; device B: AES key.
        let a = temp("a");
        let b = temp("b");
        make_key4(&a.join("key4.db"), "", &[1u8; 24]);
        make_key4(&b.join("key4.db"), "", &[2u8; 32]);
        let ka = open_keys(&a.join("key4.db"), b"").unwrap();
        let kb = open_keys(&b.join("key4.db"), b"").unwrap();
        let mut doc = Value::Null;
        let key = key_of(
            "https://git.example",
            Some("https://git.example"),
            None,
            "ana",
        );
        let v = json!({"origin": "https://git.example", "form_action": "https://git.example",
            "http_realm": null, "username_field": "user", "password_field": "pass",
            "username": "ana", "password": "s3cret", "changed": 1700000000000i64});
        put(&ka, &mut doc, &key, &v).unwrap();
        let realm_key = key_of("https://dav.example", None, Some("DAV"), "ana");
        put(
            &ka,
            &mut doc,
            &realm_key,
            &json!({"origin": "https://dav.example", "http_realm": "DAV", "username": "ana", "password": "p"}),
        )
        .unwrap();
        // Nothing readable in the file.
        let text = serde_json::to_string(&doc).unwrap();
        assert!(!text.contains("s3cret") && !text.contains("\"ana\""));
        assert_eq!(doc["logins"][0]["encType"], 1);
        let got = entries(&ka, &doc);
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].0, key);
        assert_eq!(got[0].1["password"], "s3cret");
        // B can't read A's file, but writes the same login under its own key.
        assert!(entries(&kb, &doc).is_empty());
        let mut doc_b = Value::Null;
        put(&kb, &mut doc_b, &got[0].0, &got[0].1).unwrap();
        let gb = entries(&kb, &doc_b);
        assert_eq!(gb[0].1["password"], "s3cret");
        assert_eq!(gb[0].1["changed"], 1700000000000i64);
        let raw = B64
            .decode(doc_b["logins"][0]["encryptedPassword"].as_str().unwrap())
            .unwrap();
        assert!(raw
            .windows(OID_AES256_CBC.len())
            .any(|w| w == OID_AES256_CBC));
        // A changed password replaces the login in place.
        let mut v2 = got[0].1.clone();
        v2["password"] = json!("n3w");
        put(&ka, &mut doc, &key, &v2).unwrap();
        assert_eq!(doc["logins"].as_array().unwrap().len(), 2);
        assert_eq!(entries(&ka, &doc)[0].1["password"], "n3w");
        assert!(remove(&ka, &mut doc, &key));
        assert!(!remove(&ka, &mut doc, &key));
        assert_eq!(entries(&ka, &doc).len(), 1);
        // A key that doesn't match the value is refused.
        assert!(put(&ka, &mut doc, "https://x|form:|bob", &v).is_err());
        std::fs::remove_dir_all(a).ok();
        std::fs::remove_dir_all(b).ok();
    }

    #[test]
    fn provider_reads_writes_and_keeps_a_backup() {
        let p = temp("prov");
        make_key4(&p.join("key4.db"), "", &[1u8; 24]);
        let fx = FirefoxLogins::at(p.clone());
        let mut local = BTreeMap::new();
        let setting = json!({});
        let mut cx = Context {
            platform: "linux",
            setting: &setting,
            local: &mut local,
        };
        assert!(fx.read(&mut cx).unwrap().is_empty());
        let key = format!(
            "firefox|default|{}",
            key_of("https://a.example", Some(""), None, "me")
        );
        let item = ItemPlain {
            key: key.clone(),
            provider: NAME.into(),
            value: json!({"origin": "https://a.example", "form_action": "", "username": "me", "password": "pw"}),
            value_by_platform: Map::new(),
            platforms: vec![],
            modified_at: "2026-12-05T00:00:00Z".into(),
            device: "d".into(),
            deleted: false,
            history: vec![],
        };
        fx.write(&mut cx, &item).unwrap();
        let read = fx.read(&mut cx).unwrap();
        assert_eq!(read.len(), 1);
        assert_eq!(read[0].key, key);
        fx.write(&mut cx, &item).unwrap();
        assert!(p.join("logins.json.mydm-bak").exists());
        fx.delete(&mut cx, &key).unwrap();
        assert!(fx.read(&mut cx).unwrap().is_empty());
        // Only listed in the policy turns it on.
        assert!(!listed(&json!({})));
        assert!(listed(&json!({"providers": [NAME]})));
        std::fs::remove_dir_all(p).ok();
    }
}
