// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! U2F (CTAP1) for keys without CTAP2: register and authenticate APDUs over CTAPHID_MSG. A U2F
//! signature covers `app || flags || counter || challenge`, which is exactly CTAP2's
//! `authenticator data || client data hash`, so [`super::check_assertion`] checks both.

use super::hid::{Channel, MSG};
use super::{cose_from_sec1, proto, Error, Result};
use std::time::{Duration, Instant};

pub const REGISTER: u8 = 0x01;
pub const AUTHENTICATE: u8 = 0x02;
/// P1 of authenticate: sign after a touch, or only check the key handle.
pub const ENFORCE: u8 = 0x03;
pub const CHECK_ONLY: u8 = 0x07;

pub const SW_OK: u16 = 0x9000;
pub const SW_CONDITIONS: u16 = 0x6985;
pub const SW_WRONG_DATA: u16 = 0x6a80;

/// An extended-length APDU.
pub fn apdu(ins: u8, p1: u8, data: &[u8]) -> Vec<u8> {
    let mut a = vec![0, ins, p1, 0, 0];
    a.extend_from_slice(&(data.len() as u16).to_be_bytes());
    a.extend_from_slice(data);
    a.extend_from_slice(&[0, 0]);
    a
}

fn send(ch: &mut Channel, ins: u8, p1: u8, data: &[u8]) -> Result<(u16, Vec<u8>)> {
    let mut r = ch.call(MSG, &apdu(ins, p1, data), Duration::from_secs(5))?;
    if r.len() < 2 {
        return Err(proto("U2F answer too short"));
    }
    let sw = u16::from_be_bytes([r[r.len() - 2], r[r.len() - 1]]);
    r.truncate(r.len() - 2);
    Ok((sw, r))
}

/// Repeat a U2F command until the key is touched (it answers "conditions not satisfied" until
/// then) or `timeout` passes.
fn until_touched(
    ch: &mut Channel,
    ins: u8,
    p1: u8,
    data: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>> {
    let deadline = Instant::now() + timeout;
    loop {
        match send(ch, ins, p1, data)? {
            (SW_OK, r) => return Ok(r),
            (SW_CONDITIONS, _) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(200))
            }
            (SW_CONDITIONS, _) => return Err(Error::Timeout),
            (SW_WRONG_DATA, _) => return Err(Error::NoCredentials),
            (sw, _) => return Err(proto(format!("U2F status {sw:#06x}"))),
        }
    }
}

/// Register: the key handle (our credential ID) and the public key as COSE.
pub fn register(
    ch: &mut Channel,
    app: &[u8; 32],
    challenge: &[u8; 32],
    timeout: Duration,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut d = challenge.to_vec();
    d.extend_from_slice(app);
    let r = until_touched(ch, REGISTER, 0, &d, timeout)?;
    if r.len() < 67 || r[0] != 0x05 {
        return Err(proto("bad U2F registration"));
    }
    let public = &r[1..66];
    let l = r[66] as usize;
    if l == 0 || r.len() < 67 + l {
        return Err(proto("bad U2F key handle"));
    }
    Ok((r[67..67 + l].to_vec(), cose_from_sec1(public)?))
}

fn auth_data(app: &[u8; 32], challenge: &[u8; 32], handle: &[u8]) -> Result<Vec<u8>> {
    if handle.len() > 255 {
        return Err(proto("key handle too long for U2F"));
    }
    let mut d = challenge.to_vec();
    d.extend_from_slice(app);
    d.push(handle.len() as u8);
    d.extend_from_slice(handle);
    Ok(d)
}

/// Whether the key holds `handle` (no touch needed).
pub fn knows(ch: &mut Channel, app: &[u8; 32], handle: &[u8]) -> Result<bool> {
    let d = auth_data(app, &[0; 32], handle)?;
    match send(ch, AUTHENTICATE, CHECK_ONLY, &d)? {
        (SW_CONDITIONS, _) => Ok(true),
        (SW_WRONG_DATA, _) => Ok(false),
        (sw, _) => Err(proto(format!("U2F status {sw:#06x}"))),
    }
}

/// Sign `challenge` with `handle` after a touch: the CTAP2-shaped authenticator data and the
/// signature.
pub fn authenticate(
    ch: &mut Channel,
    app: &[u8; 32],
    challenge: &[u8; 32],
    handle: &[u8],
    timeout: Duration,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let d = auth_data(app, challenge, handle)?;
    let r = until_touched(ch, AUTHENTICATE, ENFORCE, &d, timeout)?;
    if r.len() < 6 {
        return Err(proto("bad U2F signature"));
    }
    let mut ad = app.to_vec();
    ad.extend_from_slice(&r[..5]);
    Ok((ad, r[5..].to_vec()))
}
