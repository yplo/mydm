// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! CTAP2 commands (FIDO CTAP 2.1 §6): getInfo, makeCredential, getAssertion and the clientPIN
//! steps that turn the person's key PIN into a token (PIN/UV auth protocols 1 and 2, §6.5). Maps
//! are written in CTAP2's canonical order. The PIN only ever goes to the key, hashed and
//! encrypted to it; it is never kept.

use super::hid::{Channel, CBOR};
use super::{cbor, int, parse_auth_data, proto, text, AuthData, Error, Result};
use ciborium::value::Value as Cbor;
use std::collections::BTreeMap;
use std::time::Duration;

pub const MAKE_CREDENTIAL: u8 = 0x01;
pub const GET_ASSERTION: u8 = 0x02;
pub const GET_INFO: u8 = 0x04;
pub const CLIENT_PIN: u8 = 0x06;

pub const ERR_CREDENTIAL_EXCLUDED: u8 = 0x19;
pub const ERR_UNSUPPORTED_OPTION: u8 = 0x2b;
pub const ERR_INVALID_OPTION: u8 = 0x2c;
pub const ERR_KEEPALIVE_CANCEL: u8 = 0x2d;
pub const ERR_NO_CREDENTIALS: u8 = 0x2e;
pub const ERR_USER_ACTION_TIMEOUT: u8 = 0x2f;
pub const ERR_OPERATION_DENIED: u8 = 0x27;
pub const ERR_PIN_INVALID: u8 = 0x31;
pub const ERR_PIN_BLOCKED: u8 = 0x32;
pub const ERR_PIN_AUTH_INVALID: u8 = 0x33;
pub const ERR_PIN_AUTH_BLOCKED: u8 = 0x34;
pub const ERR_PIN_NOT_SET: u8 = 0x35;
pub const ERR_PIN_REQUIRED: u8 = 0x36;
pub const ERR_UV_INVALID: u8 = 0x3f;

/// pinUvAuthToken permissions (CTAP 2.1).
pub const PERM_MC: u64 = 0x01;
pub const PERM_GA: u64 = 0x02;

pub fn error(code: u8) -> Error {
    match code {
        ERR_CREDENTIAL_EXCLUDED => Error::Excluded,
        ERR_NO_CREDENTIALS => Error::NoCredentials,
        ERR_USER_ACTION_TIMEOUT | ERR_KEEPALIVE_CANCEL | ERR_OPERATION_DENIED => Error::Timeout,
        ERR_PIN_INVALID => Error::PinInvalid { retries: None },
        ERR_PIN_BLOCKED | ERR_PIN_AUTH_BLOCKED => Error::PinBlocked,
        ERR_PIN_NOT_SET => Error::PinNotSet,
        ERR_PIN_REQUIRED | ERR_PIN_AUTH_INVALID | ERR_UV_INVALID => Error::PinRequired,
        c => Error::Ctap(c),
    }
}

/// Send one CTAP2 command; the answer's map (empty when the key sent none).
pub fn command(
    ch: &mut Channel,
    code: u8,
    params: Option<Cbor>,
    timeout: Duration,
) -> Result<Vec<(Cbor, Cbor)>> {
    let mut msg = vec![code];
    if let Some(p) = params {
        msg.extend_from_slice(&cbor(&p));
    }
    let r = ch.call(CBOR, &msg, timeout)?;
    let (&status, rest) = r.split_first().ok_or_else(|| proto("empty CTAP2 answer"))?;
    if status != 0 {
        return Err(error(status));
    }
    if rest.is_empty() {
        return Ok(Vec::new());
    }
    let v: Cbor = ciborium::de::from_reader(rest).map_err(|_| proto("bad CBOR answer"))?;
    v.into_map().map_err(|_| proto("CTAP2 answer is not a map"))
}

pub fn get(m: &[(Cbor, Cbor)], k: i64) -> Option<&Cbor> {
    m.iter()
        .find(|(x, _)| x.as_integer().map(i128::from) == Some(k as i128))
        .map(|(_, v)| v)
}

fn bytes(m: &[(Cbor, Cbor)], k: i64) -> Result<Vec<u8>> {
    get(m, k)
        .and_then(Cbor::as_bytes)
        .cloned()
        .ok_or_else(|| proto(format!("answer field {k} missing")))
}

#[derive(Debug, Clone, Default)]
pub struct Info {
    pub versions: Vec<String>,
    pub aaguid: Vec<u8>,
    pub options: BTreeMap<String, bool>,
    pub pin_protocols: Vec<u64>,
}

impl Info {
    pub fn option(&self, name: &str) -> Option<bool> {
        self.options.get(name).copied()
    }
    /// The PIN is set on the key.
    pub fn pin_set(&self) -> bool {
        self.option("clientPin") == Some(true)
    }
    /// The key can take a PIN at all.
    pub fn pin_capable(&self) -> bool {
        self.option("clientPin").is_some()
    }
    /// The newest PIN protocol both sides know.
    pub fn pin_protocol(&self) -> u64 {
        if self.pin_protocols.contains(&2) {
            2
        } else {
            1
        }
    }
}

pub fn get_info(ch: &mut Channel) -> Result<Info> {
    let m = command(ch, GET_INFO, None, Duration::from_secs(5))?;
    let mut i = Info::default();
    if let Some(Cbor::Array(a)) = get(&m, 1) {
        i.versions = a
            .iter()
            .filter_map(|v| v.as_text().map(str::to_string))
            .collect();
    }
    if let Some(Cbor::Bytes(b)) = get(&m, 3) {
        i.aaguid = b.clone();
    }
    if let Some(Cbor::Map(o)) = get(&m, 4) {
        for (k, v) in o {
            if let (Some(k), Some(v)) = (k.as_text(), v.as_bool()) {
                i.options.insert(k.to_string(), v);
            }
        }
    }
    if let Some(Cbor::Array(a)) = get(&m, 6) {
        i.pin_protocols = a
            .iter()
            .filter_map(|v| v.as_integer().and_then(|i| u64::try_from(i).ok()))
            .collect();
    }
    Ok(i)
}

fn descriptor(id: &[u8]) -> Cbor {
    Cbor::Map(vec![
        (text("id"), Cbor::Bytes(id.to_vec())),
        (text("type"), text("public-key")),
    ])
}

/// What to make a credential for.
pub struct MakeCredential<'a> {
    pub client_data_hash: [u8; 32],
    pub rp_id: &'a str,
    pub user_id: &'a [u8],
    pub user_name: &'a str,
    pub exclude: &'a [Vec<u8>],
    pub pin: Option<&'a PinToken>,
}

/// A new credential: the authenticator data with its attested credential.
pub fn make_credential(
    ch: &mut Channel,
    r: &MakeCredential,
    timeout: Duration,
) -> Result<(Vec<u8>, AuthData)> {
    let mut p = vec![
        (int(1), Cbor::Bytes(r.client_data_hash.to_vec())),
        (
            int(2),
            Cbor::Map(vec![
                (text("id"), text(r.rp_id)),
                (text("name"), text("MyDM")),
            ]),
        ),
        (
            int(3),
            Cbor::Map(vec![
                (text("id"), Cbor::Bytes(r.user_id.to_vec())),
                (text("name"), text(r.user_name)),
                (text("displayName"), text(r.user_name)),
            ]),
        ),
        (
            int(4),
            Cbor::Array(
                [-7, -8]
                    .iter()
                    .map(|a| {
                        Cbor::Map(vec![
                            (text("alg"), int(*a)),
                            (text("type"), text("public-key")),
                        ])
                    })
                    .collect(),
            ),
        ),
    ];
    if !r.exclude.is_empty() {
        p.push((
            int(5),
            Cbor::Array(r.exclude.iter().map(|id| descriptor(id)).collect()),
        ));
    }
    p.push((int(7), Cbor::Map(vec![(text("rk"), Cbor::Bool(false))])));
    if let Some(t) = r.pin {
        p.push((int(8), Cbor::Bytes(t.auth(&r.client_data_hash))));
        p.push((int(9), int(t.protocol as i64)));
    }
    let m = command(ch, MAKE_CREDENTIAL, Some(Cbor::Map(p)), timeout)?;
    let raw = bytes(&m, 2)?;
    let ad = parse_auth_data(&raw)?;
    if ad.credential.is_none() {
        return Err(proto("no credential in the answer"));
    }
    Ok((raw, ad))
}

/// A signature from a key.
#[derive(Debug, Clone)]
pub struct Assertion {
    pub credential_id: Vec<u8>,
    pub auth_data: Vec<u8>,
    pub signature: Vec<u8>,
}

/// Ask for a signature by one of `allow`. With `up` false the key answers without a touch (only
/// to learn whether it holds one of the credentials).
pub fn get_assertion(
    ch: &mut Channel,
    rp_id: &str,
    client_data_hash: &[u8; 32],
    allow: &[Vec<u8>],
    up: bool,
    pin: Option<&PinToken>,
    timeout: Duration,
) -> Result<Assertion> {
    let mut p = vec![
        (int(1), text(rp_id)),
        (int(2), Cbor::Bytes(client_data_hash.to_vec())),
        (
            int(3),
            Cbor::Array(allow.iter().map(|id| descriptor(id)).collect()),
        ),
    ];
    if !up {
        p.push((int(5), Cbor::Map(vec![(text("up"), Cbor::Bool(false))])));
    }
    if let Some(t) = pin {
        p.push((int(6), Cbor::Bytes(t.auth(client_data_hash))));
        p.push((int(7), int(t.protocol as i64)));
    }
    let m = command(ch, GET_ASSERTION, Some(Cbor::Map(p)), timeout)?;
    let auth_data = bytes(&m, 2)?;
    let signature = bytes(&m, 3)?;
    // A key may leave the credential out when the allow list had one entry.
    let credential_id = match get(&m, 1) {
        Some(Cbor::Map(c)) => c
            .iter()
            .find(|(k, _)| k.as_text() == Some("id"))
            .and_then(|(_, v)| v.as_bytes().cloned())
            .ok_or_else(|| proto("credential without an ID"))?,
        _ if allow.len() == 1 => allow[0].clone(),
        _ => return Err(proto("no credential in the answer")),
    };
    Ok(Assertion {
        credential_id,
        auth_data,
        signature,
    })
}

// ---- PIN/UV auth protocols (CTAP 2.1 §6.5.6 and §6.5.7) ----

/// The secret shared with the key for one PIN exchange.
pub struct Shared {
    pub protocol: u64,
    hmac_key: Vec<u8>,
    aes_key: [u8; 32],
}

impl Shared {
    /// From ECDH's shared point's x coordinate.
    pub fn new(protocol: u64, z: &[u8]) -> Shared {
        if protocol == 2 {
            let hk = hkdf::Hkdf::<sha2::Sha256>::new(Some(&[0u8; 32]), z);
            let mut h = [0u8; 32];
            let mut a = [0u8; 32];
            hk.expand(b"CTAP2 HMAC key", &mut h).expect("32 bytes");
            hk.expand(b"CTAP2 AES key", &mut a).expect("32 bytes");
            Shared {
                protocol,
                hmac_key: h.to_vec(),
                aes_key: a,
            }
        } else {
            let k = super::sha256(z);
            Shared {
                protocol: 1,
                hmac_key: k.to_vec(),
                aes_key: k,
            }
        }
    }

    /// AES-256-CBC without padding: protocol 1 with a zero IV, protocol 2 with a random IV in
    /// front.
    pub fn encrypt(&self, pt: &[u8]) -> Vec<u8> {
        let iv: [u8; 16] = if self.protocol == 2 {
            rand::random()
        } else {
            [0; 16]
        };
        let mut out = if self.protocol == 2 {
            iv.to_vec()
        } else {
            Vec::new()
        };
        out.extend_from_slice(&cbc(&self.aes_key, &iv, pt, true));
        out
    }

    pub fn decrypt(&self, ct: &[u8]) -> Result<Vec<u8>> {
        let (iv, body) = if self.protocol == 2 {
            if ct.len() < 16 {
                return Err(proto("encrypted value too short"));
            }
            let mut iv = [0u8; 16];
            iv.copy_from_slice(&ct[..16]);
            (iv, &ct[16..])
        } else {
            ([0; 16], ct)
        };
        if body.is_empty() || body.len() % 16 != 0 {
            return Err(proto("encrypted value is not whole blocks"));
        }
        Ok(cbc(&self.aes_key, &iv, body, false))
    }

    pub fn authenticate(&self, msg: &[u8]) -> Vec<u8> {
        authenticate(self.protocol, &self.hmac_key, msg)
    }
}

/// HMAC-SHA-256, cut to 16 bytes in protocol 1.
pub fn authenticate(protocol: u64, key: &[u8], msg: &[u8]) -> Vec<u8> {
    use hmac::{Hmac, Mac};
    let mut m = <Hmac<sha2::Sha256> as Mac>::new_from_slice(key).expect("any key length");
    m.update(msg);
    let out = m.finalize().into_bytes().to_vec();
    if protocol == 2 {
        out
    } else {
        out[..16].to_vec()
    }
}

fn cbc(key: &[u8; 32], iv: &[u8; 16], data: &[u8], enc: bool) -> Vec<u8> {
    use aes::cipher::generic_array::GenericArray;
    use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
    let c = <aes::Aes256 as KeyInit>::new(GenericArray::from_slice(key));
    let mut prev = *iv;
    let mut out = Vec::with_capacity(data.len());
    for chunk in data.chunks(16) {
        let mut b = [0u8; 16];
        b[..chunk.len()].copy_from_slice(chunk);
        if enc {
            for (x, p) in b.iter_mut().zip(prev) {
                *x ^= p;
            }
            let mut g = GenericArray::from(b);
            c.encrypt_block(&mut g);
            prev.copy_from_slice(&g);
            out.extend_from_slice(&g);
        } else {
            let mut g = GenericArray::from(b);
            c.decrypt_block(&mut g);
            for (x, p) in g.iter_mut().zip(prev) {
                *x ^= p;
            }
            prev = b;
            out.extend_from_slice(&g);
        }
    }
    out
}

/// Our ECDH key as COSE (alg -25, ECDH-ES + HKDF-256, as CTAP asks).
pub fn agreement_cose(p: &p256::PublicKey) -> Cbor {
    let e = p256::EncodedPoint::from(p);
    Cbor::Map(vec![
        (int(1), int(2)),
        (int(3), int(-25)),
        (int(-1), int(1)),
        (
            int(-2),
            Cbor::Bytes(e.x().map(|x| x.to_vec()).unwrap_or_default()),
        ),
        (
            int(-3),
            Cbor::Bytes(e.y().map(|y| y.to_vec()).unwrap_or_default()),
        ),
    ])
}

/// The other side's ECDH key from COSE.
pub fn agreement_key(v: &Cbor) -> Result<p256::PublicKey> {
    let m = v
        .as_map()
        .ok_or_else(|| proto("key agreement is not a map"))?;
    let field = |k: i64| {
        m.iter()
            .find(|(x, _)| x.as_integer().map(i128::from) == Some(k as i128))
            .and_then(|(_, v)| v.as_bytes().cloned())
            .ok_or_else(|| proto("key agreement field missing"))
    };
    let (x, y) = (field(-2)?, field(-3)?);
    let mut sec1 = vec![4u8];
    sec1.extend_from_slice(&x);
    sec1.extend_from_slice(&y);
    p256::PublicKey::from_sec1_bytes(&sec1).map_err(|_| proto("bad key agreement point"))
}

/// The ECDH shared x coordinate.
pub fn ecdh(ours: &p256::ecdh::EphemeralSecret, theirs: &p256::PublicKey) -> Vec<u8> {
    ours.diffie_hellman(theirs).raw_secret_bytes().to_vec()
}

/// A token from the key's PIN, good for the commands it was asked for.
pub struct PinToken {
    pub protocol: u64,
    token: Vec<u8>,
}

impl PinToken {
    pub fn auth(&self, client_data_hash: &[u8; 32]) -> Vec<u8> {
        authenticate(self.protocol, &self.token, client_data_hash)
    }
}

/// How many PIN tries the key has left.
pub fn pin_retries(ch: &mut Channel, protocol: u64) -> Option<u32> {
    let m = command(
        ch,
        CLIENT_PIN,
        Some(Cbor::Map(vec![
            (int(1), int(protocol as i64)),
            (int(2), int(1)),
        ])),
        Duration::from_secs(5),
    )
    .ok()?;
    get(&m, 3)
        .and_then(Cbor::as_integer)
        .and_then(|i| u32::try_from(i).ok())
}

/// Turn the person's PIN into a token (getPinUvAuthTokenUsingPinWithPermissions where the key
/// has it, otherwise getPinToken).
pub fn pin_token(
    ch: &mut Channel,
    info: &Info,
    pin: &str,
    permissions: u64,
    rp_id: &str,
) -> Result<PinToken> {
    if !info.pin_capable() {
        return Err(Error::NoPinSupport);
    }
    if !info.pin_set() {
        return Err(Error::PinNotSet);
    }
    let protocol = info.pin_protocol();
    let m = command(
        ch,
        CLIENT_PIN,
        Some(Cbor::Map(vec![
            (int(1), int(protocol as i64)),
            (int(2), int(2)),
        ])),
        Duration::from_secs(5),
    )?;
    let theirs = agreement_key(get(&m, 1).ok_or_else(|| proto("no key agreement"))?)?;
    let ours = p256::ecdh::EphemeralSecret::random(&mut rand::rngs::OsRng);
    let shared = Shared::new(protocol, &ecdh(&ours, &theirs));
    let hash = super::sha256(pin.as_bytes());
    let pin_hash_enc = shared.encrypt(&hash[..16]);
    let with_permissions = info.option("pinUvAuthToken") == Some(true);
    let mut p = vec![
        (int(1), int(protocol as i64)),
        (int(2), int(if with_permissions { 9 } else { 5 })),
        (int(3), agreement_cose(&ours.public_key())),
        (int(6), Cbor::Bytes(pin_hash_enc)),
    ];
    if with_permissions {
        p.push((int(9), int(permissions as i64)));
        p.push((int(10), text(rp_id)));
    }
    let m = match command(ch, CLIENT_PIN, Some(Cbor::Map(p)), Duration::from_secs(10)) {
        Err(Error::PinInvalid { .. }) => {
            return Err(Error::PinInvalid {
                retries: pin_retries(ch, protocol),
            })
        }
        r => r?,
    };
    let token = shared.decrypt(&bytes(&m, 2)?)?;
    Ok(PinToken { protocol, token })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cbc_round_trips_for_both_protocols() {
        for proto in [1, 2] {
            let s = Shared::new(proto, &[7u8; 32]);
            let pt = [3u8; 32];
            let ct = s.encrypt(&pt);
            assert_eq!(ct.len(), if proto == 2 { 48 } else { 32 });
            assert_eq!(s.decrypt(&ct).unwrap(), pt);
            assert_eq!(s.authenticate(b"x").len(), if proto == 2 { 32 } else { 16 });
        }
    }
}
