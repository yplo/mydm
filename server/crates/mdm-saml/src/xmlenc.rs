// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Opening an `EncryptedAssertion` (docs/design/identity-sso-and-sign-in-security.md, "Encrypted
//! assertions"): one shape of XML encryption, an `EncryptedData` whose `KeyInfo` holds the one
//! `EncryptedKey`, with RSA-OAEP key transport and AES-GCM, or AES-CBC when the response's own
//! signature over the ciphertext was verified first. RSA PKCS #1 v1.5 key transport, references to
//! keys or data elsewhere and every other shape are refused before a private key is used.
//!
//! Encryption says nothing about who sent the assertion: the caller checks signatures and every
//! other rule on the opened assertion exactly as on a plain one. Whatever goes wrong once a private
//! key is involved is the one [`Error::Decryption`], and a key that doesn't open is replaced by a
//! random one, so the failure comes from the same place either way.

use crate::dsig::{b64_decode, DIGEST_SHA256, NS_DS};
use crate::request::SpKey;
use crate::response::NS_SAML;
use crate::xml::{self, Element, Node};
use crate::Error;
use rand::RngCore;

pub const NS_XENC: &str = "http://www.w3.org/2001/04/xmlenc#";
pub const NS_XENC11: &str = "http://www.w3.org/2009/xmlenc11#";
/// `EncryptedData/@Type` of an encrypted element.
pub const TYPE_ELEMENT: &str = "http://www.w3.org/2001/04/xmlenc#Element";

pub const AES128_GCM: &str = "http://www.w3.org/2009/xmlenc11#aes128-gcm";
pub const AES256_GCM: &str = "http://www.w3.org/2009/xmlenc11#aes256-gcm";
pub const AES128_CBC: &str = "http://www.w3.org/2001/04/xmlenc#aes128-cbc";
pub const AES256_CBC: &str = "http://www.w3.org/2001/04/xmlenc#aes256-cbc";

/// RSA-OAEP of XML Encryption 1.0: MGF1 with SHA-1, digest SHA-1 unless named.
pub const RSA_OAEP_MGF1P: &str = "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p";
/// RSA-OAEP of XML Encryption 1.1: digest and MGF named, SHA-1 unless they are.
pub const RSA_OAEP: &str = "http://www.w3.org/2009/xmlenc11#rsa-oaep";
pub const RSA_1_5: &str = "http://www.w3.org/2001/04/xmlenc#rsa-1_5";
pub const DIGEST_SHA1: &str = "http://www.w3.org/2000/09/xmldsig#sha1";
pub const MGF1_SHA1: &str = "http://www.w3.org/2009/xmlenc11#mgf1sha1";
pub const MGF1_SHA256: &str = "http://www.w3.org/2009/xmlenc11#mgf1sha256";

fn rej(m: impl Into<String>) -> Error {
    Error::Rejected(m.into())
}

/// The hash of an OAEP digest or mask. SHA-1 is fine here: OAEP doesn't need it to resist
/// collisions, unlike a signature.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Hash {
    Sha1,
    Sha256,
}

pub(crate) fn oaep(digest: Hash, mask: Hash) -> rsa::Oaep {
    use sha1::Sha1;
    use sha2::Sha256;
    match (digest, mask) {
        (Hash::Sha1, Hash::Sha1) => rsa::Oaep::new::<Sha1>(),
        (Hash::Sha1, Hash::Sha256) => rsa::Oaep::new_with_mgf_hash::<Sha1, Sha256>(),
        (Hash::Sha256, Hash::Sha1) => rsa::Oaep::new_with_mgf_hash::<Sha256, Sha1>(),
        (Hash::Sha256, Hash::Sha256) => rsa::Oaep::new::<Sha256>(),
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Cipher {
    Aes128Gcm,
    Aes256Gcm,
    Aes128Cbc,
    Aes256Cbc,
}

impl Cipher {
    fn parse(alg: &str) -> Result<Self, Error> {
        Ok(match alg {
            AES128_GCM => Cipher::Aes128Gcm,
            AES256_GCM => Cipher::Aes256Gcm,
            AES128_CBC => Cipher::Aes128Cbc,
            AES256_CBC => Cipher::Aes256Cbc,
            _ => {
                return Err(rej(
                    "the assertion is encrypted with a cipher that isn't accepted: use AES-256-GCM or AES-128-GCM",
                ))
            }
        })
    }

    /// CBC doesn't notice changed ciphertext, so it needs a verified signature around it.
    fn authenticated(self) -> bool {
        matches!(self, Cipher::Aes128Gcm | Cipher::Aes256Gcm)
    }

    fn key_len(self) -> usize {
        match self {
            Cipher::Aes128Gcm | Cipher::Aes128Cbc => 16,
            Cipher::Aes256Gcm | Cipher::Aes256Cbc => 32,
        }
    }

    fn open(self, key: &[u8], data: &[u8]) -> Option<Vec<u8>> {
        match self {
            Cipher::Aes128Gcm => {
                use aes_gcm::{aead::Aead, KeyInit};
                let (nonce, sealed) = data.split_first_chunk::<12>()?;
                aes_gcm::Aes128Gcm::new_from_slice(key)
                    .ok()?
                    .decrypt(&(*nonce).into(), sealed)
                    .ok()
            }
            Cipher::Aes256Gcm => {
                use aes_gcm::{aead::Aead, KeyInit};
                let (nonce, sealed) = data.split_first_chunk::<12>()?;
                aes_gcm::Aes256Gcm::new_from_slice(key)
                    .ok()?
                    .decrypt(&(*nonce).into(), sealed)
                    .ok()
            }
            Cipher::Aes128Cbc => {
                use aes::cipher::{BlockDecrypt, KeyInit};
                let c = aes::Aes128::new_from_slice(key).ok()?;
                cbc_open(data, |b| c.decrypt_block(b))
            }
            Cipher::Aes256Cbc => {
                use aes::cipher::{BlockDecrypt, KeyInit};
                let c = aes::Aes256::new_from_slice(key).ok()?;
                cbc_open(data, |b| c.decrypt_block(b))
            }
        }
    }
}

/// CBC with the initialisation vector in front and XML encryption's padding: the last byte counts
/// the padding bytes, whose values mean nothing.
fn cbc_open(data: &[u8], decrypt: impl Fn(&mut aes::Block)) -> Option<Vec<u8>> {
    let (blocks, rest) = data.as_chunks::<16>();
    if !rest.is_empty() || blocks.len() < 2 {
        return None;
    }
    let mut out = Vec::with_capacity(data.len());
    for w in blocks.windows(2) {
        let mut b = aes::Block::from(w[1]);
        decrypt(&mut b);
        out.extend(b.iter().zip(&w[0]).map(|(x, p)| x ^ p));
    }
    let pad = usize::from(*out.last()?);
    if !(1..=16).contains(&pad) {
        return None;
    }
    out.truncate(out.len() - pad);
    Some(out)
}

/// Refuse any child element not named here.
fn only(e: &Element, allowed: &[(&str, &str)]) -> Result<(), Error> {
    match e
        .elements()
        .find(|c| !allowed.iter().any(|(ns, l)| c.is(ns, l)))
    {
        None => Ok(()),
        Some(c) => Err(rej(format!(
            "unexpected element {} in {}",
            c.local, e.local
        ))),
    }
}

fn need<'a>(e: &'a Element, ns: &str, local: &str) -> Result<&'a Element, Error> {
    e.child(ns, local)?
        .ok_or_else(|| rej(format!("no {local} in {}", e.local)))
}

/// The bytes inside `CipherData`; a `CipherReference` to somewhere else is refused.
fn cipher_value(e: &Element) -> Result<Vec<u8>, Error> {
    let cd = need(e, NS_XENC, "CipherData")?;
    only(cd, &[(NS_XENC, "CipherValue")])?;
    let v = need(cd, NS_XENC, "CipherValue")?;
    only(v, &[])?;
    b64_decode(&v.text())
}

fn digest_of(method: &Element) -> Result<Hash, Error> {
    match method
        .child(NS_DS, "DigestMethod")?
        .map(|d| d.attr("Algorithm"))
    {
        None | Some(Some(DIGEST_SHA1)) => Ok(Hash::Sha1),
        Some(Some(DIGEST_SHA256)) => Ok(Hash::Sha256),
        _ => Err(rej("the OAEP digest isn't accepted: use SHA-256 or SHA-1")),
    }
}

/// How the content key was wrapped.
fn key_transport(ek: &Element) -> Result<(Hash, Hash), Error> {
    let m = need(ek, NS_XENC, "EncryptionMethod")?;
    match m.attr("Algorithm") {
        Some(RSA_OAEP_MGF1P) => {
            only(m, &[(NS_DS, "DigestMethod")])?;
            Ok((digest_of(m)?, Hash::Sha1))
        }
        Some(RSA_OAEP) => {
            only(m, &[(NS_DS, "DigestMethod"), (NS_XENC11, "MGF")])?;
            let mask = match m.child(NS_XENC11, "MGF")?.map(|g| g.attr("Algorithm")) {
                None | Some(Some(MGF1_SHA1)) => Hash::Sha1,
                Some(Some(MGF1_SHA256)) => Hash::Sha256,
                _ => {
                    return Err(rej(
                        "the OAEP mask isn't accepted: use MGF1 with SHA-256 or SHA-1",
                    ))
                }
            };
            Ok((digest_of(m)?, mask))
        }
        Some(RSA_1_5) => Err(rej(
            "the assertion's key is encrypted with RSA PKCS #1 v1.5, which isn't accepted: use RSA-OAEP",
        )),
        _ => Err(rej(
            "the assertion's key isn't encrypted with RSA-OAEP, the only way accepted",
        )),
    }
}

/// Whether the response carries an `EncryptedAssertion` anywhere.
pub(crate) fn has_encrypted(root: &Element) -> bool {
    root.descendants()
        .iter()
        .any(|e| e.is(NS_SAML, "EncryptedAssertion"))
}

/// Put the opened assertion where the response's `EncryptedAssertion` is. `response_verified`: the
/// response's own signature, which covers the ciphertext, was verified already.
pub(crate) fn open_in_place(
    mut root: Element,
    keys: &[SpKey],
    response_verified: bool,
) -> Result<Element, Error> {
    let all = root.descendants();
    let count = |ns: &str, local: &str| all.iter().filter(|e| e.is(ns, local)).count();
    if count(NS_SAML, "EncryptedAssertion") != 1 || count(NS_SAML, "Assertion") != 0 {
        return Err(rej("the response must hold exactly one assertion"));
    }
    if count(NS_XENC, "EncryptedData") != 1 || count(NS_XENC, "EncryptedKey") != 1 {
        return Err(rej(
            "the encrypted assertion must hold exactly one EncryptedData and one EncryptedKey",
        ));
    }
    let (at, holder) = root
        .children
        .iter()
        .enumerate()
        .find_map(|(i, n)| match n {
            Node::Element(e) if e.is(NS_SAML, "EncryptedAssertion") => Some((i, e)),
            _ => None,
        })
        .ok_or_else(|| rej("the assertion must be directly inside the response"))?;
    only(holder, &[(NS_XENC, "EncryptedData")])?;
    let ed = need(holder, NS_XENC, "EncryptedData")?;
    if ed.attr("Type").is_some_and(|t| t != TYPE_ELEMENT) {
        return Err(rej("the encrypted data isn't a whole element"));
    }
    only(
        ed,
        &[
            (NS_XENC, "EncryptionMethod"),
            (NS_DS, "KeyInfo"),
            (NS_XENC, "CipherData"),
        ],
    )?;
    let method = need(ed, NS_XENC, "EncryptionMethod")?;
    only(method, &[])?;
    let cipher = Cipher::parse(method.attr("Algorithm").unwrap_or(""))?;
    if !cipher.authenticated() && !response_verified {
        return Err(rej(
            "the assertion is encrypted with AES-CBC, which is accepted only when the whole response is signed: sign the response too, or use AES-GCM",
        ));
    }
    let info = need(ed, NS_DS, "KeyInfo")?;
    only(info, &[(NS_XENC, "EncryptedKey")])?;
    let ek = need(info, NS_XENC, "EncryptedKey")?;
    // The KeyInfo here may name a certificate; it is a hint and never used.
    only(
        ek,
        &[
            (NS_XENC, "EncryptionMethod"),
            (NS_DS, "KeyInfo"),
            (NS_XENC, "CipherData"),
        ],
    )?;
    let (digest, mask) = key_transport(ek)?;
    let wrapped = cipher_value(ek)?;
    let data = cipher_value(ed)?;

    // Every key is tried, and a random one stands in when none opens (see the module docs).
    let mut key = vec![0u8; cipher.key_len()];
    rand::rngs::OsRng.fill_bytes(&mut key);
    let mut found = false;
    for k in keys {
        if let Some(p) = k.unwrap_key(oaep(digest, mask), &wrapped) {
            if !found && p.len() == key.len() {
                key = p;
                found = true;
            }
        }
    }
    let plain = cipher.open(&key, &data).ok_or(Error::Decryption)?;
    // The assertion takes the EncryptedAssertion's place, one level inside the response.
    let assertion = xml::parse_fragment(&plain, holder, 1).map_err(|_| Error::Decryption)?;
    if !assertion.is(NS_SAML, "Assertion") {
        return Err(Error::Decryption);
    }
    root.children[at] = Node::Element(assertion);
    Ok(root)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cbc_checks_length_and_padding() {
        let same = |_: &mut aes::Block| {};
        // With an identity "cipher" and a zero vector the plaintext is the data itself.
        let mut d = vec![0u8; 32];
        d[16..19].copy_from_slice(b"abc");
        d[31] = 13;
        assert_eq!(cbc_open(&d, same).unwrap(), b"abc");
        d[31] = 16;
        assert_eq!(cbc_open(&d, same).unwrap(), b"");
        for bad in [0u8, 17, 255] {
            d[31] = bad;
            assert!(cbc_open(&d, same).is_none());
        }
        assert!(cbc_open(&d[..16], same).is_none());
        assert!(cbc_open(&d[..31], same).is_none());
        assert!(cbc_open(&[], same).is_none());
    }

    #[test]
    fn gcm_opens_a_published_vector() {
        // NIST GCM test case 14 (AES-256, zero key, zero nonce, one zero block).
        let sealed = [
            0xce, 0xa7, 0x40, 0x3d, 0x4d, 0x60, 0x6b, 0x6e, 0x07, 0x4e, 0xc5, 0xd3, 0xba, 0xf3,
            0x9d, 0x18, 0xd0, 0xd1, 0xc8, 0xa7, 0x99, 0x99, 0x6b, 0xf0, 0x26, 0x5b, 0x98, 0xb5,
            0xd4, 0x8a, 0xb9, 0x19,
        ];
        let mut data = vec![0u8; 12];
        data.extend_from_slice(&sealed);
        assert_eq!(
            Cipher::Aes256Gcm.open(&[0u8; 32], &data).unwrap(),
            vec![0u8; 16]
        );
        data[20] ^= 1;
        assert!(Cipher::Aes256Gcm.open(&[0u8; 32], &data).is_none());
        assert!(Cipher::Aes256Gcm.open(&[0u8; 32], &[0u8; 5]).is_none());
    }
}
