// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! WebAuthn / FIDO2 security keys and passkeys for console sign-in (PLAN.md, "Console sign-in":
//! phishing-resistant factor; older U2F keys work through WebAuthn). A small verifier that does
//! exactly what the server needs, with no outside service:
//!
//! - registration: `clientDataJSON` (type `webauthn.create`, our challenge, our origin) and the
//!   attestation object's authenticator data (our RP ID hash, user present, attested credential);
//!   the credential's COSE public key is stored. Attestation statements are not verified
//!   (`attestation: "none"`); the AAGUID is recorded for an optional allow-list later.
//! - sign-in: `clientDataJSON` (type `webauthn.get`, challenge, origin), authenticator data (RP ID
//!   hash, user present, user verified when required, sign count moving forward) and the
//!   signature over `authenticatorData || SHA-256(clientDataJSON)` with ES256, EdDSA or RS256.
//!
//! The relying party is the console's own address (`MDM_CONSOLE_URL`), so keys bind to the MDM.

use base64::Engine;
use ciborium::value::Value as Cbor;
use serde_json::Value;
use sha2::{Digest, Sha256};

pub fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

pub fn unb64(s: &str) -> Result<Vec<u8>, String> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s.trim_end_matches('='))
        .map_err(|_| "bad base64url".to_string())
}

/// The relying party: origin `https://mdm.example` (or `http://localhost:8080` in a lab) and its
/// host as RP ID.
#[derive(Debug, Clone)]
pub struct Rp {
    pub origin: String,
    pub id: String,
}

impl Rp {
    pub fn from_url(url: &str) -> Option<Rp> {
        let u = reqwest::Url::parse(url).ok()?;
        let host = u.host_str()?.to_string();
        if host.parse::<std::net::IpAddr>().is_ok() {
            return None; // WebAuthn needs a domain name (use localhost in a lab)
        }
        let origin = u.origin().ascii_serialization();
        Some(Rp { origin, id: host })
    }
}

fn client_data(json: &[u8], typ: &str, challenge: &str, rp: &Rp) -> Result<(), String> {
    let v: Value = serde_json::from_slice(json).map_err(|_| "clientDataJSON is not JSON")?;
    if v["type"] != typ {
        return Err("wrong ceremony type".into());
    }
    let got = v["challenge"].as_str().unwrap_or_default();
    if !mdm_core::secrets::constant_time_eq(got.as_bytes(), challenge.as_bytes()) {
        return Err("challenge does not match".into());
    }
    if v["origin"] != rp.origin.as_str() {
        return Err(format!("origin {} is not {}", v["origin"], rp.origin));
    }
    if v["crossOrigin"] == true {
        return Err("cross-origin use refused".into());
    }
    Ok(())
}

struct AuthData<'a> {
    flags: u8,
    sign_count: u32,
    attested: Option<(&'a [u8], &'a [u8], Vec<u8>)>, // aaguid, credential id, COSE key bytes
}

const UP: u8 = 0x01;
const UV: u8 = 0x04;
const AT: u8 = 0x40;

fn auth_data<'a>(d: &'a [u8], rp: &Rp) -> Result<AuthData<'a>, String> {
    if d.len() < 37 {
        return Err("authenticator data too short".into());
    }
    if d[..32] != Sha256::digest(rp.id.as_bytes())[..] {
        return Err("authenticator data is for another site".into());
    }
    let flags = d[32];
    let sign_count = u32::from_be_bytes([d[33], d[34], d[35], d[36]]);
    let attested = if flags & AT != 0 {
        if d.len() < 55 {
            return Err("attested credential data too short".into());
        }
        let aaguid = &d[37..53];
        let len = u16::from_be_bytes([d[53], d[54]]) as usize;
        let id = d.get(55..55 + len).ok_or("credential id truncated")?;
        // The COSE key is one CBOR item; anything after it is extensions.
        let rest = &d[55 + len..];
        let mut cur = std::io::Cursor::new(rest);
        let _: Cbor = ciborium::de::from_reader(&mut cur).map_err(|_| "bad COSE key")?;
        let key = rest[..cur.position() as usize].to_vec();
        Some((aaguid, id, key))
    } else {
        None
    };
    Ok(AuthData {
        flags,
        sign_count,
        attested,
    })
}

pub struct Registered {
    pub credential_id: Vec<u8>,
    pub public_key: Vec<u8>,
    pub aaguid: String,
    pub sign_count: u32,
}

/// Check a registration (`navigator.credentials.create`) for `challenge`.
pub fn verify_registration(
    client_data_json: &[u8],
    attestation_object: &[u8],
    challenge: &str,
    rp: &Rp,
    require_uv: bool,
) -> Result<Registered, String> {
    client_data(client_data_json, "webauthn.create", challenge, rp)?;
    let att: Cbor =
        ciborium::de::from_reader(attestation_object).map_err(|_| "bad attestation object")?;
    let map = att.as_map().ok_or("attestation object is not a map")?;
    let auth = map
        .iter()
        .find(|(k, _)| k.as_text() == Some("authData"))
        .and_then(|(_, v)| v.as_bytes())
        .ok_or("no authData")?;
    let ad = auth_data(auth, rp)?;
    if ad.flags & UP == 0 {
        return Err("user not present".into());
    }
    if require_uv && ad.flags & UV == 0 {
        return Err("this account needs a key with a PIN or biometric".into());
    }
    let (aaguid, id, key) = ad.attested.ok_or("no credential in the registration")?;
    cose_check(&key)?;
    Ok(Registered {
        credential_id: id.to_vec(),
        public_key: key,
        aaguid: hex::encode(aaguid),
        sign_count: ad.sign_count,
    })
}

/// Check an assertion (`navigator.credentials.get`); returns the new sign count.
#[allow(clippy::too_many_arguments)]
pub fn verify_assertion(
    client_data_json: &[u8],
    authenticator_data: &[u8],
    signature: &[u8],
    public_key: &[u8],
    stored_count: u32,
    challenge: &str,
    rp: &Rp,
    require_uv: bool,
) -> Result<u32, String> {
    client_data(client_data_json, "webauthn.get", challenge, rp)?;
    let ad = auth_data(authenticator_data, rp)?;
    if ad.flags & UP == 0 {
        return Err("user not present".into());
    }
    if require_uv && ad.flags & UV == 0 {
        return Err("PIN or biometric required".into());
    }
    // Counters only move forward (a cloned key shows up as a counter going back). Keys that
    // always report 0 (many passkeys) are allowed.
    if (ad.sign_count != 0 || stored_count != 0) && ad.sign_count <= stored_count {
        return Err("signature counter went backwards: the key may be cloned".into());
    }
    let mut msg = authenticator_data.to_vec();
    msg.extend_from_slice(&Sha256::digest(client_data_json));
    cose_verify(public_key, &msg, signature)?;
    Ok(ad.sign_count)
}

fn cose_map(key: &[u8]) -> Result<Vec<(i128, Cbor)>, String> {
    let v: Cbor = ciborium::de::from_reader(key).map_err(|_| "bad COSE key")?;
    let m = v.into_map().map_err(|_| "COSE key is not a map")?;
    Ok(m.into_iter()
        .filter_map(|(k, v)| k.as_integer().map(|i| (i128::from(i), v)))
        .collect())
}

fn get(m: &[(i128, Cbor)], k: i128) -> Option<&Cbor> {
    m.iter().find(|(x, _)| *x == k).map(|(_, v)| v)
}

/// The algorithms accepted: ES256 (-7), EdDSA (-8), RS256 (-257).
fn cose_check(key: &[u8]) -> Result<i128, String> {
    let m = cose_map(key)?;
    let alg = get(&m, 3)
        .and_then(Cbor::as_integer)
        .map(i128::from)
        .ok_or("COSE key has no alg")?;
    match alg {
        -7 | -8 | -257 => Ok(alg),
        a => Err(format!("unsupported key algorithm {a}")),
    }
}

fn cose_verify(key: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), String> {
    let m = cose_map(key)?;
    let bytes = |k: i128| {
        get(&m, k)
            .and_then(Cbor::as_bytes)
            .cloned()
            .ok_or("COSE key field missing")
    };
    match cose_check(key)? {
        -7 => {
            use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
            let (x, y) = (bytes(-2)?, bytes(-3)?);
            let mut sec1 = vec![4u8];
            sec1.extend_from_slice(&x);
            sec1.extend_from_slice(&y);
            let vk = VerifyingKey::from_sec1_bytes(&sec1).map_err(|_| "bad P-256 key")?;
            let s = Signature::from_der(sig).map_err(|_| "bad ECDSA signature")?;
            vk.verify(msg, &s)
                .map_err(|_| "signature does not verify".to_string())
        }
        -8 => {
            use ed25519_dalek::Verifier;
            let x: [u8; 32] = bytes(-2)?.try_into().map_err(|_| "bad Ed25519 key")?;
            let vk = ed25519_dalek::VerifyingKey::from_bytes(&x).map_err(|_| "bad Ed25519 key")?;
            let s =
                ed25519_dalek::Signature::from_slice(sig).map_err(|_| "bad Ed25519 signature")?;
            vk.verify(msg, &s)
                .map_err(|_| "signature does not verify".to_string())
        }
        _ => {
            use rsa::pkcs1v15::{Signature, VerifyingKey};
            use rsa::signature::Verifier;
            let n = rsa::BigUint::from_bytes_be(&bytes(-1)?);
            let e = rsa::BigUint::from_bytes_be(&bytes(-2)?);
            let pk = rsa::RsaPublicKey::new(n, e).map_err(|_| "bad RSA key")?;
            let vk = VerifyingKey::<Sha256>::new(pk);
            let s = Signature::try_from(sig).map_err(|_| "bad RSA signature")?;
            vk.verify(msg, &s)
                .map_err(|_| "signature does not verify".to_string())
        }
    }
}

/// A software authenticator for tests (P-256, `fmt: none`).
pub mod soft {
    use super::*;
    use p256::ecdsa::{signature::Signer, Signature, SigningKey};

    pub struct Key {
        pub sk: SigningKey,
        pub id: Vec<u8>,
        pub count: u32,
    }

    impl Key {
        pub fn new() -> Key {
            Key {
                sk: SigningKey::random(&mut rand::rngs::OsRng),
                id: b"test-credential-1".to_vec(),
                count: 0,
            }
        }

        fn cose(&self) -> Vec<u8> {
            let p = self.sk.verifying_key().to_encoded_point(false);
            let m = Cbor::Map(vec![
                (Cbor::Integer(1.into()), Cbor::Integer(2.into())),
                (Cbor::Integer(3.into()), Cbor::Integer((-7).into())),
                (Cbor::Integer((-1).into()), Cbor::Integer(1.into())),
                (
                    Cbor::Integer((-2).into()),
                    Cbor::Bytes(p.x().unwrap().to_vec()),
                ),
                (
                    Cbor::Integer((-3).into()),
                    Cbor::Bytes(p.y().unwrap().to_vec()),
                ),
            ]);
            let mut out = vec![];
            ciborium::ser::into_writer(&m, &mut out).unwrap();
            out
        }

        fn client(&self, typ: &str, challenge: &str, origin: &str) -> Vec<u8> {
            serde_json::json!({"type": typ, "challenge": challenge, "origin": origin, "crossOrigin": false}).to_string().into_bytes()
        }

        /// (clientDataJSON, attestationObject) for `navigator.credentials.create`.
        pub fn register(&self, challenge: &str, rp_id: &str, origin: &str) -> (Vec<u8>, Vec<u8>) {
            let mut ad = Sha256::digest(rp_id.as_bytes()).to_vec();
            ad.push(UP | UV | AT);
            ad.extend_from_slice(&self.count.to_be_bytes());
            ad.extend_from_slice(&[0u8; 16]);
            ad.extend_from_slice(&(self.id.len() as u16).to_be_bytes());
            ad.extend_from_slice(&self.id);
            ad.extend_from_slice(&self.cose());
            let att = Cbor::Map(vec![
                (Cbor::Text("fmt".into()), Cbor::Text("none".into())),
                (Cbor::Text("attStmt".into()), Cbor::Map(vec![])),
                (Cbor::Text("authData".into()), Cbor::Bytes(ad)),
            ]);
            let mut out = vec![];
            ciborium::ser::into_writer(&att, &mut out).unwrap();
            (self.client("webauthn.create", challenge, origin), out)
        }

        /// (clientDataJSON, authenticatorData, signature) for `navigator.credentials.get`.
        pub fn assert(
            &mut self,
            challenge: &str,
            rp_id: &str,
            origin: &str,
        ) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
            self.count += 1;
            let mut ad = Sha256::digest(rp_id.as_bytes()).to_vec();
            ad.push(UP | UV);
            ad.extend_from_slice(&self.count.to_be_bytes());
            let cd = self.client("webauthn.get", challenge, origin);
            let mut msg = ad.clone();
            msg.extend_from_slice(&Sha256::digest(&cd));
            let sig: Signature = self.sk.sign(&msg);
            (cd, ad, sig.to_der().as_bytes().to_vec())
        }
    }

    impl Default for Key {
        fn default() -> Self {
            Self::new()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn register_and_assert() {
        let rp = Rp::from_url("http://localhost:8080").unwrap();
        assert!(
            Rp::from_url("http://127.0.0.1:8080").is_none(),
            "IP addresses can't be RP IDs"
        );
        let mut k = soft::Key::new();
        let (cd, att) = k.register("chal-1", "localhost", "http://localhost:8080");
        let r = verify_registration(&cd, &att, "chal-1", &rp, true).unwrap();
        assert_eq!(r.credential_id, k.id);
        assert!(
            verify_registration(&cd, &att, "chal-2", &rp, false).is_err(),
            "wrong challenge"
        );
        let evil = Rp::from_url("https://evil.example").unwrap();
        assert!(
            verify_registration(&cd, &att, "chal-1", &evil, false).is_err(),
            "wrong origin"
        );

        let (cd, ad, sig) = k.assert("chal-3", "localhost", "http://localhost:8080");
        let n = verify_assertion(&cd, &ad, &sig, &r.public_key, 0, "chal-3", &rp, true).unwrap();
        assert_eq!(n, 1);
        assert!(
            verify_assertion(&cd, &ad, &sig, &r.public_key, 1, "chal-3", &rp, true).is_err(),
            "replayed counter"
        );
        let mut bad = sig.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert!(verify_assertion(&cd, &ad, &bad, &r.public_key, 0, "chal-3", &rp, true).is_err());
        let (cd2, ad2, sig2) = k.assert("chal-4", "evil.example", "http://localhost:8080");
        assert!(
            verify_assertion(&cd2, &ad2, &sig2, &r.public_key, 1, "chal-4", &rp, false).is_err(),
            "other RP"
        );
    }
}
