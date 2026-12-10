// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! A software security key for tests (feature `soft-fido`): the key side of CTAPHID, CTAP2
//! (getInfo, makeCredential, getAssertion, clientPIN with PIN protocols 1 and 2) and U2F, held
//! in memory. Never built into a release: it exists so the agent's and the server's tests run
//! the real protocol code without hardware.

use super::ctap2::{self, agreement_cose, agreement_key, ecdh, get, Shared};
use super::hid::{frame, Assembler, HidDevice, BROADCAST, CAP_CBOR, CAP_NMSG, CAP_WINK, REPORT};
use super::hid::{CBOR, INIT, KEEPALIVE, MSG, PING};
use super::{cbor, es256_cose, int, sha256, text, AT, UP, UV};
use ciborium::value::Value as Cbor;
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// How the simulated key behaves.
#[derive(Debug, Clone)]
pub struct Config {
    /// Speaks CTAP2 (otherwise U2F only).
    pub cbor: bool,
    /// Also speaks U2F.
    pub u2f: bool,
    /// Can take a PIN (CTAP2 only).
    pub pin_capable: bool,
    pub pin: Option<String>,
    pub pin_protocols: Vec<u64>,
    /// Has getPinUvAuthTokenUsingPinWithPermissions (CTAP 2.1).
    pub permissions: bool,
    /// Answers up=false probes (some CTAP 2.0 keys refuse the option).
    pub silent_probe: bool,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            cbor: true,
            u2f: true,
            pin_capable: true,
            pin: None,
            pin_protocols: vec![2, 1],
            permissions: true,
            silent_probe: true,
        }
    }
}

impl Config {
    pub fn u2f_only() -> Config {
        Config {
            cbor: false,
            u2f: true,
            pin_capable: false,
            pin_protocols: vec![],
            ..Config::default()
        }
    }
}

struct Cred {
    id: Vec<u8>,
    app: [u8; 32],
    key: SigningKey,
}

struct Inner {
    cfg: Config,
    touch: bool,
    touches: u32,
    creds: Vec<Cred>,
    counter: u32,
    out: VecDeque<[u8; REPORT]>,
    asm: Assembler,
    next_cid: u32,
    agreement: Option<p256::ecdh::EphemeralSecret>,
    token: Option<Vec<u8>>,
    retries: u32,
}

/// The key; clones share it, so a test can hand one to the agent and look at it afterwards.
#[derive(Clone)]
pub struct SoftKey(Arc<Mutex<Inner>>);

impl SoftKey {
    pub fn new(cfg: Config) -> SoftKey {
        SoftKey(Arc::new(Mutex::new(Inner {
            cfg,
            touch: true,
            touches: 0,
            creds: Vec::new(),
            counter: 0,
            out: VecDeque::new(),
            asm: Assembler::default(),
            next_cid: 1,
            agreement: None,
            token: None,
            retries: 8,
        })))
    }

    pub fn device(&self) -> Box<dyn HidDevice> {
        Box::new(self.clone())
    }

    /// Whether the person touches the key when it asks.
    pub fn set_touch(&self, on: bool) {
        self.0.lock().unwrap().touch = on;
    }

    pub fn touches(&self) -> u32 {
        self.0.lock().unwrap().touches
    }

    pub fn credentials(&self) -> usize {
        self.0.lock().unwrap().creds.len()
    }

    pub fn pin_retries(&self) -> u32 {
        self.0.lock().unwrap().retries
    }

    /// Make the counter go back, as a cloned key would.
    pub fn set_counter(&self, c: u32) {
        self.0.lock().unwrap().counter = c;
    }
}

impl HidDevice for SoftKey {
    fn write(&mut self, report: &[u8; REPORT]) -> std::io::Result<()> {
        let mut k = self.0.lock().unwrap();
        let cid = u32::from_be_bytes([report[0], report[1], report[2], report[3]]);
        if let Ok(Some((cmd, data))) = k.asm.push(report) {
            let answer = k.handle(cid, cmd, &data);
            for (c, d) in answer {
                for p in
                    frame(if cmd == INIT { BROADCAST } else { cid }, c, &d).expect("small answers")
                {
                    k.out.push_back(p);
                }
            }
        }
        Ok(())
    }

    fn read(&mut self, _timeout: Duration) -> std::io::Result<Option<[u8; REPORT]>> {
        Ok(self.0.lock().unwrap().out.pop_front())
    }

    fn name(&self) -> String {
        "soft".into()
    }
}

fn status(code: u8) -> Vec<(u8, Vec<u8>)> {
    vec![(CBOR, vec![code])]
}

impl Inner {
    fn handle(&mut self, _cid: u32, cmd: u8, data: &[u8]) -> Vec<(u8, Vec<u8>)> {
        match cmd {
            INIT => {
                let mut d = data[..8.min(data.len())].to_vec();
                d.extend_from_slice(&self.next_cid.to_be_bytes());
                self.next_cid += 1;
                let mut caps = CAP_WINK;
                if self.cfg.cbor {
                    caps |= CAP_CBOR;
                }
                if !self.cfg.u2f {
                    caps |= CAP_NMSG;
                }
                d.extend_from_slice(&[2, 5, 4, 0, caps]);
                vec![(INIT, d)]
            }
            PING => vec![(PING, data.to_vec())],
            CBOR if self.cfg.cbor && !data.is_empty() => {
                let params: Vec<(Cbor, Cbor)> = if data.len() > 1 {
                    match ciborium::de::from_reader::<Cbor, _>(&data[1..]) {
                        Ok(Cbor::Map(m)) => m,
                        _ => return status(0x12),
                    }
                } else {
                    Vec::new()
                };
                match data[0] {
                    ctap2::GET_INFO => self.info(),
                    ctap2::CLIENT_PIN => self.client_pin(&params),
                    ctap2::MAKE_CREDENTIAL => self.make_credential(&params),
                    ctap2::GET_ASSERTION => self.get_assertion(&params),
                    _ => status(0x01),
                }
            }
            MSG if self.cfg.u2f => self.u2f(data),
            _ => vec![(super::hid::ERROR, vec![0x01])],
        }
    }

    fn ok(m: Vec<(Cbor, Cbor)>) -> Vec<(u8, Vec<u8>)> {
        let mut d = vec![0u8];
        d.extend_from_slice(&cbor(&Cbor::Map(m)));
        vec![(CBOR, d)]
    }

    fn info(&self) -> Vec<(u8, Vec<u8>)> {
        let mut opts = vec![
            (text("rk"), Cbor::Bool(false)),
            (text("up"), Cbor::Bool(true)),
        ];
        if self.cfg.pin_capable {
            opts.push((text("clientPin"), Cbor::Bool(self.cfg.pin.is_some())));
        }
        if self.cfg.permissions {
            opts.push((text("pinUvAuthToken"), Cbor::Bool(true)));
        }
        Self::ok(vec![
            (
                int(1),
                Cbor::Array(vec![text("U2F_V2"), text("FIDO_2_0"), text("FIDO_2_1")]),
            ),
            (int(3), Cbor::Bytes(vec![0x5f; 16])),
            (int(4), Cbor::Map(opts)),
            (
                int(6),
                Cbor::Array(
                    self.cfg
                        .pin_protocols
                        .iter()
                        .map(|p| int(*p as i64))
                        .collect(),
                ),
            ),
        ])
    }

    fn client_pin(&mut self, p: &[(Cbor, Cbor)]) -> Vec<(u8, Vec<u8>)> {
        let n = |k: i64| get(p, k).and_then(Cbor::as_integer).map(i128::from);
        let protocol = n(1).unwrap_or(0) as u64;
        if !self.cfg.pin_protocols.contains(&protocol) {
            return status(0x02);
        }
        match n(2) {
            Some(1) => Self::ok(vec![(int(3), int(self.retries as i64))]),
            Some(2) => {
                let s = p256::ecdh::EphemeralSecret::random(&mut rand::rngs::OsRng);
                let cose = agreement_cose(&s.public_key());
                self.agreement = Some(s);
                Self::ok(vec![(int(1), cose)])
            }
            Some(5) | Some(9) => {
                let Some(pin) = self.cfg.pin.clone() else {
                    return status(ctap2::ERR_PIN_NOT_SET);
                };
                if self.retries == 0 {
                    return status(ctap2::ERR_PIN_BLOCKED);
                }
                let (Some(ours), Some(theirs)) = (
                    self.agreement.as_ref(),
                    get(p, 3).and_then(|v| agreement_key(v).ok()),
                ) else {
                    return status(0x14);
                };
                let shared = Shared::new(protocol, &ecdh(ours, &theirs));
                let enc = get(p, 6)
                    .and_then(Cbor::as_bytes)
                    .cloned()
                    .unwrap_or_default();
                let ok = shared
                    .decrypt(&enc)
                    .is_ok_and(|h| h == sha256(pin.as_bytes())[..16]);
                if !ok {
                    self.retries -= 1;
                    self.agreement = None;
                    return status(if self.retries == 0 {
                        ctap2::ERR_PIN_BLOCKED
                    } else {
                        ctap2::ERR_PIN_INVALID
                    });
                }
                self.retries = 8;
                let token: [u8; 32] = rand::random();
                self.token = Some(token.to_vec());
                Self::ok(vec![(int(2), Cbor::Bytes(shared.encrypt(&token)))])
            }
            _ => status(0x02),
        }
    }

    /// The PIN check of a request: `Ok(uv)` or the error status.
    fn pin_auth(&self, p: &[(Cbor, Cbor)], cdh: &[u8], auth_key: i64) -> Result<bool, u8> {
        match get(p, auth_key).and_then(Cbor::as_bytes) {
            Some(auth) => {
                let protocol = get(p, auth_key + 1)
                    .and_then(Cbor::as_integer)
                    .map(i128::from)
                    .unwrap_or(0) as u64;
                let Some(token) = &self.token else {
                    return Err(ctap2::ERR_PIN_AUTH_INVALID);
                };
                if ctap2::authenticate(protocol, token, cdh) != *auth {
                    return Err(ctap2::ERR_PIN_AUTH_INVALID);
                }
                Ok(true)
            }
            None => Ok(false),
        }
    }

    fn wait_touch(&mut self, out: &mut Vec<(u8, Vec<u8>)>) -> bool {
        out.push((KEEPALIVE, vec![2]));
        if self.touch {
            self.touches += 1;
        }
        self.touch
    }

    fn make_credential(&mut self, p: &[(Cbor, Cbor)]) -> Vec<(u8, Vec<u8>)> {
        let cdh = get(p, 1)
            .and_then(Cbor::as_bytes)
            .cloned()
            .unwrap_or_default();
        let rp = get(p, 2)
            .and_then(Cbor::as_map)
            .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some("id")))
            .and_then(|(_, v)| v.as_text())
            .unwrap_or_default()
            .to_string();
        let app = sha256(rp.as_bytes());
        let uv = match self.pin_auth(p, &cdh, 8) {
            Ok(uv) => uv,
            Err(e) => return status(e),
        };
        if self.cfg.pin.is_some() && !uv {
            return status(ctap2::ERR_PIN_REQUIRED);
        }
        let mut out = Vec::new();
        let excluded = get(p, 5).and_then(Cbor::as_array).is_some_and(|a| {
            a.iter().any(|d| {
                let id = d
                    .as_map()
                    .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some("id")))
                    .and_then(|(_, v)| v.as_bytes());
                id.is_some_and(|id| self.creds.iter().any(|c| c.id == *id && c.app == app))
            })
        });
        if !self.wait_touch(&mut out) {
            out.extend(status(ctap2::ERR_USER_ACTION_TIMEOUT));
            return out;
        }
        if excluded {
            out.extend(status(ctap2::ERR_CREDENTIAL_EXCLUDED));
            return out;
        }
        let key = SigningKey::random(&mut rand::rngs::OsRng);
        let id: [u8; 32] = rand::random();
        let point = key.verifying_key().to_encoded_point(false);
        let cose = es256_cose(point.x().unwrap(), point.y().unwrap());
        self.counter += 1;
        let mut ad = app.to_vec();
        ad.push(UP | AT | if uv { UV } else { 0 });
        ad.extend_from_slice(&self.counter.to_be_bytes());
        ad.extend_from_slice(&[0x5f; 16]);
        ad.extend_from_slice(&(id.len() as u16).to_be_bytes());
        ad.extend_from_slice(&id);
        ad.extend_from_slice(&cose);
        self.creds.push(Cred {
            id: id.to_vec(),
            app,
            key,
        });
        out.extend(Self::ok(vec![
            (int(1), text("none")),
            (int(2), Cbor::Bytes(ad)),
            (int(3), Cbor::Map(vec![])),
        ]));
        out
    }

    fn get_assertion(&mut self, p: &[(Cbor, Cbor)]) -> Vec<(u8, Vec<u8>)> {
        let rp = get(p, 1).and_then(Cbor::as_text).unwrap_or_default();
        let app = sha256(rp.as_bytes());
        let cdh = get(p, 2)
            .and_then(Cbor::as_bytes)
            .cloned()
            .unwrap_or_default();
        let up = get(p, 5)
            .and_then(Cbor::as_map)
            .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some("up")))
            .and_then(|(_, v)| v.as_bool())
            .unwrap_or(true);
        if !up && !self.cfg.silent_probe {
            return status(ctap2::ERR_INVALID_OPTION);
        }
        let allow: Vec<Vec<u8>> = get(p, 3)
            .and_then(Cbor::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|d| {
                        d.as_map()
                            .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some("id")))
                            .and_then(|(_, v)| v.as_bytes().cloned())
                    })
                    .collect()
            })
            .unwrap_or_default();
        let Some(ci) = self
            .creds
            .iter()
            .position(|c| c.app == app && allow.contains(&c.id))
        else {
            return status(ctap2::ERR_NO_CREDENTIALS);
        };
        let uv = match self.pin_auth(p, &cdh, 6) {
            Ok(uv) => uv,
            Err(e) => return status(e),
        };
        let mut out = Vec::new();
        if up && !self.wait_touch(&mut out) {
            out.extend(status(ctap2::ERR_USER_ACTION_TIMEOUT));
            return out;
        }
        self.counter += 1;
        let mut ad = app.to_vec();
        ad.push(if up { UP } else { 0 } | if uv { UV } else { 0 });
        ad.extend_from_slice(&self.counter.to_be_bytes());
        let mut msg = ad.clone();
        msg.extend_from_slice(&cdh);
        let c = &self.creds[ci];
        let sig: Signature = c.key.sign(&msg);
        out.extend(Self::ok(vec![
            (
                int(1),
                Cbor::Map(vec![
                    (text("id"), Cbor::Bytes(c.id.clone())),
                    (text("type"), text("public-key")),
                ]),
            ),
            (int(2), Cbor::Bytes(ad)),
            (int(3), Cbor::Bytes(sig.to_der().as_bytes().to_vec())),
        ]));
        out
    }

    fn u2f(&mut self, a: &[u8]) -> Vec<(u8, Vec<u8>)> {
        let sw = |sw: u16| vec![(MSG, sw.to_be_bytes().to_vec())];
        if a.len() < 7 {
            return sw(0x6700);
        }
        let (ins, p1) = (a[1], a[2]);
        let lc = u16::from_be_bytes([a[5], a[6]]) as usize;
        let d = &a[7..(7 + lc).min(a.len())];
        match ins {
            super::u2f::REGISTER if d.len() == 64 => {
                if !self.touch {
                    return sw(0x6985);
                }
                self.touches += 1;
                let mut app = [0u8; 32];
                app.copy_from_slice(&d[32..64]);
                let key = SigningKey::random(&mut rand::rngs::OsRng);
                let id: [u8; 64] = std::array::from_fn(|_| rand::random());
                let mut r = vec![0x05];
                r.extend_from_slice(key.verifying_key().to_encoded_point(false).as_bytes());
                r.push(id.len() as u8);
                r.extend_from_slice(&id);
                // A real key adds its attestation certificate and signature; nothing reads them.
                r.extend_from_slice(&[0x30, 0x00]);
                self.creds.push(Cred {
                    id: id.to_vec(),
                    app,
                    key,
                });
                r.extend_from_slice(&0x9000u16.to_be_bytes());
                vec![(MSG, r)]
            }
            super::u2f::AUTHENTICATE if d.len() >= 65 => {
                let challenge = &d[..32];
                let mut app = [0u8; 32];
                app.copy_from_slice(&d[32..64]);
                let l = d[64] as usize;
                let kh = &d[65..(65 + l).min(d.len())];
                let Some(ci) = self.creds.iter().position(|c| c.app == app && c.id == kh) else {
                    return sw(0x6a80);
                };
                if p1 == super::u2f::CHECK_ONLY || !self.touch {
                    return sw(0x6985);
                }
                self.touches += 1;
                self.counter += 1;
                let mut msg = app.to_vec();
                msg.push(UP);
                msg.extend_from_slice(&self.counter.to_be_bytes());
                msg.extend_from_slice(challenge);
                let sig: Signature = self.creds[ci].key.sign(&msg);
                let mut r = vec![UP];
                r.extend_from_slice(&self.counter.to_be_bytes());
                r.extend_from_slice(sig.to_der().as_bytes());
                r.extend_from_slice(&0x9000u16.to_be_bytes());
                vec![(MSG, r)]
            }
            _ => sw(0x6d00),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::client::{self, register, Ask, Asserted, Credential};
    use super::super::{rp_id, Error};
    use super::*;

    fn ask(pin: Option<&str>, require_pin: bool) -> Ask<'_> {
        Ask {
            pin,
            require_pin,
            touch: Duration::from_secs(5),
        }
    }

    /// With a challenge of the client's own.
    fn assert(
        devs: Vec<Box<dyn super::super::hid::HidDevice>>,
        rp: &str,
        creds: &[Credential],
        ask: &Ask,
    ) -> super::super::Result<Asserted> {
        client::assert(devs, rp, creds, ask, None)
    }

    fn cred(r: &super::super::client::Registered) -> Credential {
        Credential {
            id: r.id.clone(),
            public_key: r.public_key.clone(),
            sign_count: 0,
        }
    }

    #[test]
    fn ctap2_register_and_sign_in() {
        let rp = rp_id(&uuid::Uuid::nil());
        let key = SoftKey::new(Config::default());
        let r = register(vec![key.device()], &rp, b"u", "ana", &[], &ask(None, false)).unwrap();
        assert!(!r.u2f && r.aaguid == vec![0x5f; 16]);
        // The same key again is refused.
        assert_eq!(
            register(
                vec![key.device()],
                &rp,
                b"u",
                "ana",
                std::slice::from_ref(&r.id),
                &ask(None, false)
            ),
            Err(Error::Excluded)
        );
        let mut c = cred(&r);
        let a = assert(vec![key.device()], &rp, &[c.clone()], &ask(None, false)).unwrap();
        assert_eq!(a.index, 0);
        c.sign_count = a.sign_count;
        // With a server's challenge the same proof can be checked there.
        let given = [9u8; 32];
        let one = std::slice::from_ref(&c);
        let s = client::assert(vec![key.device()], &rp, one, &ask(None, false), Some(given));
        let s = s.unwrap();
        let check = |hash: &[u8; 32]| {
            super::super::check_assertion(
                &c.public_key,
                &rp,
                hash,
                &s.auth_data,
                &s.signature,
                c.sign_count,
                false,
            )
        };
        assert!(check(&given).is_ok());
        assert!(check(&[8; 32]).is_err(), "another challenge");
        c.sign_count = s.sign_count;
        // Another tenant's relying party finds nothing.
        assert_eq!(
            assert(
                vec![key.device()],
                "mydm:other",
                &[c.clone()],
                &ask(None, false)
            ),
            Err(Error::NoCredentials)
        );
        // A clone (counter back) is refused.
        key.set_counter(0);
        assert_eq!(
            assert(vec![key.device()], &rp, &[c.clone()], &ask(None, false)),
            Err(Error::CounterBackwards)
        );
        // No touch.
        key.set_touch(false);
        assert_eq!(
            assert(vec![key.device()], &rp, &[c], &ask(None, false)),
            Err(Error::Timeout)
        );
    }

    #[test]
    fn the_key_holding_the_credential_is_found_among_several() {
        let rp = rp_id(&uuid::Uuid::nil());
        let mine = SoftKey::new(Config::default());
        let other = SoftKey::new(Config {
            silent_probe: false,
            ..Config::default()
        });
        let r = register(
            vec![mine.device()],
            &rp,
            b"u",
            "ana",
            &[],
            &ask(None, false),
        )
        .unwrap();
        assert_eq!(
            register(
                vec![mine.device(), other.device()],
                &rp,
                b"u",
                "ana",
                &[],
                &ask(None, false)
            ),
            Err(Error::SeveralKeys)
        );
        let before = other.touches();
        let a = assert(
            vec![other.device(), mine.device()],
            &rp,
            &[cred(&r)],
            &ask(None, false),
        )
        .unwrap();
        assert_eq!(a.index, 0);
        assert_eq!(
            other.touches(),
            before,
            "the other key isn't asked for a touch"
        );
    }

    #[test]
    fn pin_with_both_protocols() {
        let rp = rp_id(&uuid::Uuid::nil());
        for (protocols, permissions) in [(vec![2, 1], true), (vec![1], false)] {
            let key = SoftKey::new(Config {
                pin: Some("4711".into()),
                pin_protocols: protocols,
                permissions,
                ..Config::default()
            });
            // A key with a PIN set wants it to register.
            assert_eq!(
                register(vec![key.device()], &rp, b"u", "ana", &[], &ask(None, false)),
                Err(Error::PinRequired)
            );
            assert!(matches!(
                register(
                    vec![key.device()],
                    &rp,
                    b"u",
                    "ana",
                    &[],
                    &ask(Some("0000"), true)
                ),
                Err(Error::PinInvalid { retries: Some(7) })
            ));
            let r = register(
                vec![key.device()],
                &rp,
                b"u",
                "ana",
                &[],
                &ask(Some("4711"), true),
            )
            .unwrap();
            assert_eq!(key.pin_retries(), 8);
            let c = cred(&r);
            assert_eq!(
                assert(
                    vec![key.device()],
                    &rp,
                    std::slice::from_ref(&c),
                    &ask(None, true)
                ),
                Err(Error::PinRequired)
            );
            assert!(assert(vec![key.device()], &rp, &[c], &ask(Some("4711"), true)).is_ok());
        }
        // require_pin on a key without a PIN, or that can't take one.
        let unset = SoftKey::new(Config::default());
        assert_eq!(
            register(
                vec![unset.device()],
                &rp,
                b"u",
                "ana",
                &[],
                &ask(None, true)
            ),
            Err(Error::PinNotSet)
        );
        let incapable = SoftKey::new(Config {
            pin_capable: false,
            ..Config::default()
        });
        assert_eq!(
            register(
                vec![incapable.device()],
                &rp,
                b"u",
                "ana",
                &[],
                &ask(None, true)
            ),
            Err(Error::NoPinSupport)
        );
    }

    #[test]
    fn u2f_keys() {
        let rp = rp_id(&uuid::Uuid::nil());
        let key = SoftKey::new(Config::u2f_only());
        let r = register(vec![key.device()], &rp, b"u", "ana", &[], &ask(None, false)).unwrap();
        assert!(r.u2f && r.aaguid.is_empty());
        assert_eq!(
            register(
                vec![key.device()],
                &rp,
                b"u",
                "ana",
                std::slice::from_ref(&r.id),
                &ask(None, false)
            ),
            Err(Error::Excluded)
        );
        assert_eq!(
            register(vec![key.device()], &rp, b"u", "ana", &[], &ask(None, true)),
            Err(Error::NoPinSupport)
        );
        let a = assert(vec![key.device()], &rp, &[cred(&r)], &ask(None, false)).unwrap();
        assert_eq!(a.index, 0);
        assert!(a.sign_count > 0);
        key.set_touch(false);
        let quick = Ask {
            touch: Duration::from_millis(300),
            ..ask(None, false)
        };
        assert_eq!(
            assert(vec![key.device()], &rp, &[cred(&r)], &quick),
            Err(Error::Timeout)
        );
    }
}
