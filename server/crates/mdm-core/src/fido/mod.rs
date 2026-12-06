// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! FIDO2 and U2F security keys as a second factor at the OS sign-in (contract §35.9,
//! docs/design/identity-sso-and-sign-in-security.md "Second factors at the OS sign-in"). Pure
//! Rust and agent-safe: the agent talks to keys plugged into the device over CTAPHID ([`hid`]),
//! CTAP2 ([`ctap2`], with PIN protocols 1 and 2) or, for older keys, U2F ([`u2f`]); [`client`]
//! puts them together. The OS part (opening `/dev/hidraw*` or a Windows HID path) is the agent's.
//!
//! Only the credential's ID and public key are kept, on the device and on the server: nothing
//! secret. A sign-in sends the key a fresh challenge and checks the signature and the signature
//! counter here ([`check_assertion`]). Keys sign with ES256 or EdDSA (asked for in that order);
//! U2F keys always ES256.

pub mod client;
pub mod ctap2;
pub mod hid;
#[cfg(any(test, feature = "soft-fido"))]
pub mod soft;
pub mod u2f;

use ciborium::value::Value as Cbor;
use sha2::{Digest, Sha256};

/// COSE algorithm numbers we accept.
pub const ES256: i64 = -7;
pub const EDDSA: i64 = -8;

/// Authenticator data flags.
pub const UP: u8 = 0x01;
pub const UV: u8 = 0x04;
pub const AT: u8 = 0x40;
pub const ED: u8 = 0x80;

/// The relying party a tenant's sign-in credentials are made for (contract §35.9). Not a web
/// address, so a browser can never use them (web sign-in has its own passkeys).
pub fn rp_id(tenant: &uuid::Uuid) -> String {
    format!("mydm:{tenant}")
}

#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    #[error("no security key is plugged in")]
    NoDevice,
    #[error("more than one security key is plugged in: leave only the one to add")]
    SeveralKeys,
    #[error("the security key wasn't touched in time")]
    Timeout,
    #[error("none of the plugged-in security keys is registered for this account")]
    NoCredentials,
    #[error("the security key's PIN is needed")]
    PinRequired,
    #[error("wrong PIN for the security key")]
    PinInvalid { retries: Option<u32> },
    #[error("the security key's PIN is blocked: reset the key or use another factor")]
    PinBlocked,
    #[error("the security key has no PIN: set one with the key maker's tool first")]
    PinNotSet,
    #[error("this security key can't check a PIN")]
    NoPinSupport,
    #[error("this security key is already registered")]
    Excluded,
    #[error("the security key refused (CTAP error {0:#04x})")]
    Ctap(u8),
    #[error("the security key answered something unexpected: {0}")]
    Protocol(String),
    #[error("the security key's signature does not verify")]
    BadSignature,
    #[error("the security key's counter went backwards: it may be cloned")]
    CounterBackwards,
    #[error("security key I/O: {0}")]
    Io(String),
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e.to_string())
    }
}

pub type Result<T> = std::result::Result<T, Error>;

pub(crate) fn proto(s: impl Into<String>) -> Error {
    Error::Protocol(s.into())
}

/// Authenticator data (WebAuthn §6.1): what a key signs, with its counter and flags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthData {
    pub rp_id_hash: [u8; 32],
    pub flags: u8,
    pub sign_count: u32,
    pub credential: Option<Attested>,
}

/// The new credential in a registration's authenticator data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attested {
    pub aaguid: [u8; 16],
    pub id: Vec<u8>,
    /// The COSE public key as the key encoded it.
    pub public_key: Vec<u8>,
}

pub fn parse_auth_data(b: &[u8]) -> Result<AuthData> {
    if b.len() < 37 {
        return Err(proto("authenticator data too short"));
    }
    let mut rp_id_hash = [0u8; 32];
    rp_id_hash.copy_from_slice(&b[..32]);
    let flags = b[32];
    let sign_count = u32::from_be_bytes([b[33], b[34], b[35], b[36]]);
    let mut credential = None;
    if flags & AT != 0 {
        if b.len() < 55 {
            return Err(proto("attested credential data too short"));
        }
        let mut aaguid = [0u8; 16];
        aaguid.copy_from_slice(&b[37..53]);
        let l = u16::from_be_bytes([b[53], b[54]]) as usize;
        let start = 55 + l;
        if l == 0 || l > 1023 || b.len() <= start {
            return Err(proto("bad credential ID length"));
        }
        let id = b[55..start].to_vec();
        let mut cur = std::io::Cursor::new(&b[start..]);
        let _: Cbor = ciborium::de::from_reader(&mut cur).map_err(|_| proto("bad COSE key"))?;
        let end = start + cur.position() as usize;
        credential = Some(Attested {
            aaguid,
            id,
            public_key: b[start..end].to_vec(),
        });
    }
    Ok(AuthData {
        rp_id_hash,
        flags,
        sign_count,
        credential,
    })
}

pub fn sha256(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

// ---- COSE keys ----

fn cose_map(key: &[u8]) -> Result<Vec<(i128, Cbor)>> {
    let v: Cbor = ciborium::de::from_reader(key).map_err(|_| proto("bad COSE key"))?;
    let m = v.into_map().map_err(|_| proto("COSE key is not a map"))?;
    Ok(m.into_iter()
        .filter_map(|(k, v)| k.as_integer().map(|i| (i128::from(i), v)))
        .collect())
}

fn cose_get(m: &[(i128, Cbor)], k: i128) -> Option<&Cbor> {
    m.iter().find(|(x, _)| *x == k).map(|(_, v)| v)
}

fn cose_bytes(m: &[(i128, Cbor)], k: i128) -> Result<Vec<u8>> {
    cose_get(m, k)
        .and_then(Cbor::as_bytes)
        .cloned()
        .ok_or_else(|| proto("COSE key field missing"))
}

fn cose_int(m: &[(i128, Cbor)], k: i128) -> Option<i128> {
    cose_get(m, k).and_then(Cbor::as_integer).map(i128::from)
}

/// The key's algorithm, after checking it is a well-formed ES256 or EdDSA (Ed25519) key.
pub fn cose_alg(key: &[u8]) -> Result<i64> {
    let m = cose_map(key)?;
    match cose_int(&m, 3) {
        Some(-7) => {
            if cose_int(&m, 1) != Some(2) || cose_int(&m, -1) != Some(1) {
                return Err(proto("ES256 key is not an EC2 P-256 key"));
            }
            p256_key(&m)?;
            Ok(ES256)
        }
        Some(-8) => {
            if cose_int(&m, 1) != Some(1) || cose_int(&m, -1) != Some(6) {
                return Err(proto("EdDSA key is not Ed25519"));
            }
            ed25519_key(&m)?;
            Ok(EDDSA)
        }
        a => Err(proto(format!("unsupported key algorithm {a:?}"))),
    }
}

fn p256_key(m: &[(i128, Cbor)]) -> Result<p256::ecdsa::VerifyingKey> {
    let (x, y) = (cose_bytes(m, -2)?, cose_bytes(m, -3)?);
    if x.len() != 32 || y.len() != 32 {
        return Err(proto("bad P-256 coordinates"));
    }
    let mut sec1 = vec![4u8];
    sec1.extend_from_slice(&x);
    sec1.extend_from_slice(&y);
    p256::ecdsa::VerifyingKey::from_sec1_bytes(&sec1).map_err(|_| proto("bad P-256 key"))
}

fn ed25519_key(m: &[(i128, Cbor)]) -> Result<ed25519_dalek::VerifyingKey> {
    let x: [u8; 32] = cose_bytes(m, -2)?
        .try_into()
        .map_err(|_| proto("bad Ed25519 key"))?;
    ed25519_dalek::VerifyingKey::from_bytes(&x).map_err(|_| proto("bad Ed25519 key"))
}

/// Check `sig` over `msg` with a COSE public key.
pub fn cose_verify(key: &[u8], msg: &[u8], sig: &[u8]) -> Result<()> {
    let m = cose_map(key)?;
    match cose_alg(key)? {
        ES256 => {
            use p256::ecdsa::signature::Verifier;
            let s = p256::ecdsa::Signature::from_der(sig).map_err(|_| Error::BadSignature)?;
            p256_key(&m)?
                .verify(msg, &s)
                .map_err(|_| Error::BadSignature)
        }
        _ => {
            use ed25519_dalek::Verifier;
            let s = ed25519_dalek::Signature::from_slice(sig).map_err(|_| Error::BadSignature)?;
            ed25519_key(&m)?
                .verify(msg, &s)
                .map_err(|_| Error::BadSignature)
        }
    }
}

/// A COSE ES256 key from x and y.
pub fn es256_cose(x: &[u8], y: &[u8]) -> Vec<u8> {
    cbor(&Cbor::Map(vec![
        (int(1), int(2)),
        (int(3), int(-7)),
        (int(-1), int(1)),
        (int(-2), Cbor::Bytes(x.to_vec())),
        (int(-3), Cbor::Bytes(y.to_vec())),
    ]))
}

/// A COSE ES256 key from an uncompressed SEC1 point (U2F's public key).
pub fn cose_from_sec1(p: &[u8]) -> Result<Vec<u8>> {
    if p.len() != 65 || p[0] != 4 {
        return Err(proto("U2F public key is not an uncompressed P-256 point"));
    }
    p256::PublicKey::from_sec1_bytes(p).map_err(|_| proto("bad U2F public key"))?;
    Ok(es256_cose(&p[1..33], &p[33..]))
}

pub(crate) fn int(i: i64) -> Cbor {
    Cbor::Integer(i.into())
}

pub(crate) fn text(s: &str) -> Cbor {
    Cbor::Text(s.to_string())
}

pub(crate) fn cbor(v: &Cbor) -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::ser::into_writer(v, &mut out).expect("CBOR to a Vec");
    out
}

/// Check a sign-in: the key signed `auth_data || client_data_hash` for our relying party, the
/// person touched it, entered the PIN when `require_uv`, and the counter moved forward (keys that
/// always report 0 are allowed, as in the console). Returns the new counter.
pub fn check_assertion(
    public_key: &[u8],
    rp_id: &str,
    client_data_hash: &[u8; 32],
    auth_data: &[u8],
    signature: &[u8],
    stored_count: u32,
    require_uv: bool,
) -> Result<u32> {
    let ad = parse_auth_data(auth_data)?;
    if ad.rp_id_hash != sha256(rp_id.as_bytes()) {
        return Err(proto("signed for another relying party"));
    }
    if ad.flags & UP == 0 {
        return Err(proto("the key wasn't touched"));
    }
    if require_uv && ad.flags & UV == 0 {
        return Err(Error::PinRequired);
    }
    let mut msg = auth_data.to_vec();
    msg.extend_from_slice(client_data_hash);
    cose_verify(public_key, &msg, signature)?;
    if (ad.sign_count != 0 || stored_count != 0) && ad.sign_count <= stored_count {
        return Err(Error::CounterBackwards);
    }
    Ok(ad.sign_count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_and_signatures() {
        use p256::ecdsa::{signature::Signer, Signature, SigningKey};
        let sk = SigningKey::random(&mut rand::rngs::OsRng);
        let p = sk.verifying_key().to_encoded_point(false);
        let cose = cose_from_sec1(p.as_bytes()).unwrap();
        assert_eq!(cose_alg(&cose).unwrap(), ES256);
        let rp = "mydm:t";
        let mut ad = sha256(rp.as_bytes()).to_vec();
        ad.push(UP);
        ad.extend_from_slice(&5u32.to_be_bytes());
        let cdh = sha256(b"challenge");
        let mut msg = ad.clone();
        msg.extend_from_slice(&cdh);
        let sig: Signature = sk.sign(&msg);
        let der = sig.to_der();
        assert_eq!(
            check_assertion(&cose, rp, &cdh, &ad, der.as_bytes(), 4, false),
            Ok(5)
        );
        assert_eq!(
            check_assertion(&cose, rp, &cdh, &ad, der.as_bytes(), 5, false),
            Err(Error::CounterBackwards)
        );
        assert_eq!(
            check_assertion(&cose, rp, &cdh, &ad, der.as_bytes(), 0, true),
            Err(Error::PinRequired)
        );
        assert!(check_assertion(&cose, "mydm:other", &cdh, &ad, der.as_bytes(), 0, false).is_err());
        let other = sha256(b"other");
        assert_eq!(
            check_assertion(&cose, rp, &other, &ad, der.as_bytes(), 0, false),
            Err(Error::BadSignature)
        );
        // Neither RSA nor a malformed map.
        assert!(cose_alg(&cbor(&Cbor::Map(vec![(int(3), int(-257))]))).is_err());
        assert!(cose_alg(b"\x01").is_err());
    }
}
