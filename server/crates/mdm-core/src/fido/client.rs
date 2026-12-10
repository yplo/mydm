// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Registering a security key and signing in with one, over whatever keys are plugged in: CTAP2
//! where the key speaks it, U2F otherwise (contract §35.9). The agent hands in the opened HID
//! devices and the person's key PIN when they typed one.

use super::ctap2::{self, Info, MakeCredential, PinToken, PERM_GA, PERM_MC};
use super::hid::{Channel, HidDevice};
use super::{check_assertion, sha256, u2f, Error, Result, UV};
use std::time::Duration;

/// A credential as the device holds it.
#[derive(Debug, Clone)]
pub struct Credential {
    pub id: Vec<u8>,
    /// COSE public key.
    pub public_key: Vec<u8>,
    pub sign_count: u32,
}

/// A new credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Registered {
    pub id: Vec<u8>,
    pub public_key: Vec<u8>,
    /// The key model's AAGUID (empty for U2F keys).
    pub aaguid: Vec<u8>,
    pub u2f: bool,
}

/// What the person must give and how long they have to touch the key.
#[derive(Debug, Clone, Copy)]
pub struct Ask<'a> {
    pub pin: Option<&'a str>,
    pub require_pin: bool,
    pub touch: Duration,
}

/// A token from the PIN when one was typed (and the key has one), or the reason one is needed.
fn token(
    ch: &mut Channel,
    info: &Info,
    ask: &Ask,
    permissions: u64,
    rp_id: &str,
) -> Result<Option<PinToken>> {
    match ask.pin {
        Some(pin) if info.pin_set() || ask.require_pin => {
            ctap2::pin_token(ch, info, pin, permissions, rp_id).map(Some)
        }
        Some(_) => Ok(None),
        None if !ask.require_pin => Ok(None),
        None if !info.pin_capable() => Err(Error::NoPinSupport),
        None if !info.pin_set() => Err(Error::PinNotSet),
        None => Err(Error::PinRequired),
    }
}

/// Register the one key plugged in. `exclude` lists the account's credentials already held, so
/// the same key isn't added twice.
pub fn register(
    mut devs: Vec<Box<dyn HidDevice>>,
    rp_id: &str,
    user_id: &[u8],
    user_name: &str,
    exclude: &[Vec<u8>],
    ask: &Ask,
) -> Result<Registered> {
    let dev = match devs.len() {
        0 => return Err(Error::NoDevice),
        1 => devs.remove(0),
        _ => return Err(Error::SeveralKeys),
    };
    let mut ch = Channel::open(dev)?;
    let client_data_hash = sha256(&rand::random::<[u8; 32]>());
    if ch.has_cbor() {
        let info = ctap2::get_info(&mut ch)?;
        let pin = token(&mut ch, &info, ask, PERM_MC, rp_id)?;
        let (_, ad) = ctap2::make_credential(
            &mut ch,
            &MakeCredential {
                client_data_hash,
                rp_id,
                user_id,
                user_name,
                exclude,
                pin: pin.as_ref(),
            },
            ask.touch,
        )?;
        if ask.require_pin && ad.flags & UV == 0 {
            return Err(Error::PinRequired);
        }
        let c = ad.credential.expect("checked by make_credential");
        super::cose_alg(&c.public_key)?;
        return Ok(Registered {
            id: c.id,
            public_key: c.public_key,
            aaguid: c.aaguid.to_vec(),
            u2f: false,
        });
    }
    if !ch.has_msg() {
        return Err(super::proto("the key speaks neither CTAP2 nor U2F"));
    }
    if ask.require_pin {
        return Err(Error::NoPinSupport);
    }
    let app = sha256(rp_id.as_bytes());
    for id in exclude {
        if u2f::knows(&mut ch, &app, id).unwrap_or(false) {
            return Err(Error::Excluded);
        }
    }
    let (id, public_key) = u2f::register(&mut ch, &app, &client_data_hash, ask.touch)?;
    Ok(Registered {
        id,
        public_key,
        aaguid: Vec::new(),
        u2f: true,
    })
}

/// A checked sign-in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asserted {
    /// Which of the credentials signed.
    pub index: usize,
    pub sign_count: u32,
    /// What the key answered, for a server that gave the challenge and checks it too.
    pub auth_data: Vec<u8>,
    pub signature: Vec<u8>,
}

/// Sign in with whichever plugged-in key holds one of `creds`: a fresh challenge, the key's
/// signature checked against the stored public key, the counter moving forward. `challenge`: the
/// client data hash a server chose (contract §41); `None` makes a random one here.
pub fn assert(
    devs: Vec<Box<dyn HidDevice>>,
    rp_id: &str,
    creds: &[Credential],
    ask: &Ask,
    challenge: Option<[u8; 32]>,
) -> Result<Asserted> {
    if devs.is_empty() {
        return Err(Error::NoDevice);
    }
    if creds.is_empty() {
        return Err(Error::NoCredentials);
    }
    let client_data_hash = challenge.unwrap_or_else(|| sha256(&rand::random::<[u8; 32]>()));
    let ids: Vec<Vec<u8>> = creds.iter().map(|c| c.id.clone()).collect();
    let mut last = Error::NoCredentials;
    let finish = |id: &[u8], auth_data: &[u8], sig: &[u8]| -> Result<Asserted> {
        let index = creds
            .iter()
            .position(|c| c.id == id)
            .ok_or(Error::NoCredentials)?;
        let c = &creds[index];
        let sign_count = check_assertion(
            &c.public_key,
            rp_id,
            &client_data_hash,
            auth_data,
            sig,
            c.sign_count,
            ask.require_pin,
        )?;
        Ok(Asserted {
            index,
            sign_count,
            auth_data: auth_data.to_vec(),
            signature: sig.to_vec(),
        })
    };
    for dev in devs {
        let mut ch = match Channel::open(dev) {
            Ok(c) => c,
            Err(e) => {
                last = e;
                continue;
            }
        };
        if ch.has_cbor() {
            let info = match ctap2::get_info(&mut ch) {
                Ok(i) => i,
                Err(e) => {
                    last = e;
                    continue;
                }
            };
            // Without a touch: does this key hold one of them?
            let probe = ctap2::get_assertion(
                &mut ch,
                rp_id,
                &client_data_hash,
                &ids,
                false,
                None,
                Duration::from_secs(5),
            );
            let allow = match probe {
                Ok(a) => vec![a.credential_id],
                Err(Error::NoCredentials) => continue,
                Err(Error::Ctap(ctap2::ERR_INVALID_OPTION | ctap2::ERR_UNSUPPORTED_OPTION))
                | Err(Error::PinRequired) => ids.clone(),
                Err(e) => {
                    last = e;
                    continue;
                }
            };
            let pin = token(&mut ch, &info, ask, PERM_GA, rp_id)?;
            let a = match ctap2::get_assertion(
                &mut ch,
                rp_id,
                &client_data_hash,
                &allow,
                true,
                pin.as_ref(),
                ask.touch,
            ) {
                // A key that couldn't be probed and holds none of them.
                Err(Error::NoCredentials) => continue,
                r => r?,
            };
            return finish(&a.credential_id, &a.auth_data, &a.signature);
        }
        if !ch.has_msg() {
            continue;
        }
        let app = sha256(rp_id.as_bytes());
        for id in &ids {
            if !u2f::knows(&mut ch, &app, id).unwrap_or(false) {
                continue;
            }
            if ask.require_pin {
                return Err(Error::NoPinSupport);
            }
            let (ad, sig) = u2f::authenticate(&mut ch, &app, &client_data_hash, id, ask.touch)?;
            return finish(id, &ad, &sig);
        }
    }
    Err(last)
}
