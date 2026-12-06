// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! One-time passwords: HOTP (RFC 4226) and TOTP (RFC 6238, SHA-1, 6 digits, 30 s steps), plus
//! the base32 that authenticator apps use. Shared by the console's second factors and the sign-in
//! factors that agents check offline (docs/design/identity-sso-and-sign-in-security.md, "Second
//! factors at the OS sign-in").

use hmac::{Hmac, Mac};

pub const TOTP_STEP: i64 = 30;
pub const DIGITS: u32 = 6;
/// HOTP look-ahead window (PLAN.md: 10).
pub const HOTP_WINDOW: u64 = 10;

const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

pub fn base32_encode(data: &[u8]) -> String {
    let mut out = String::new();
    let (mut buf, mut bits) = (0u32, 0u32);
    for &b in data {
        buf = (buf << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((buf >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((buf << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// Lenient decode: ignores spaces, dashes, case and `=` padding.
pub fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = vec![];
    let (mut buf, mut bits) = (0u32, 0u32);
    for c in s.chars().filter(|c| !matches!(c, ' ' | '-' | '=')) {
        let v = ALPHABET
            .iter()
            .position(|&a| a as char == c.to_ascii_uppercase())? as u32;
        buf = (buf << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    Some(out)
}

pub fn hotp(secret: &[u8], counter: u64, digits: u32) -> String {
    let mut mac = Hmac::<sha1::Sha1>::new_from_slice(secret).expect("any key length");
    mac.update(&counter.to_be_bytes());
    let h = mac.finalize().into_bytes();
    let off = (h[19] & 0x0f) as usize;
    let bin = (u32::from(h[off] & 0x7f) << 24)
        | (u32::from(h[off + 1]) << 16)
        | (u32::from(h[off + 2]) << 8)
        | u32::from(h[off + 3]);
    format!(
        "{:0width$}",
        bin % 10u32.pow(digits),
        width = digits as usize
    )
}

fn eq(a: &str, b: &str) -> bool {
    crate::secrets::constant_time_eq(a.as_bytes(), b.as_bytes())
}

/// TOTP check with ±1 step of clock skew. Returns the matching step, which must be greater than
/// the last step used (a code is accepted once).
pub fn totp_verify(secret: &[u8], code: &str, unix: i64, last_step: i64) -> Option<i64> {
    let now = unix / TOTP_STEP;
    (now - 1..=now + 1)
        .filter(|s| *s > last_step)
        .find(|s| eq(&hotp(secret, *s as u64, DIGITS), code))
}

/// HOTP check in the look-ahead window. Returns the next counter to store.
pub fn hotp_verify(secret: &[u8], code: &str, counter: u64) -> Option<u64> {
    (counter..counter + HOTP_WINDOW)
        .find(|c| eq(&hotp(secret, *c, DIGITS), code))
        .map(|c| c + 1)
}

pub fn otpauth_uri(kind: &str, issuer: &str, account: &str, secret_b32: &str) -> String {
    let enc = |s: &str| {
        s.bytes()
            .map(|b| {
                if b.is_ascii_alphanumeric() || b"-_.".contains(&b) {
                    (b as char).to_string()
                } else {
                    format!("%{b:02X}")
                }
            })
            .collect::<String>()
    };
    let mut u = format!(
        "otpauth://{kind}/{}:{}?secret={secret_b32}&issuer={}&digits={DIGITS}",
        enc(issuer),
        enc(account),
        enc(issuer)
    );
    if kind == "totp" {
        u += &format!("&period={TOTP_STEP}");
    } else {
        u += "&counter=0";
    }
    u
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc4226_vectors() {
        let k = b"12345678901234567890";
        let want = [
            "755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583",
            "399871", "520489",
        ];
        for (i, w) in want.iter().enumerate() {
            assert_eq!(hotp(k, i as u64, 6), *w);
        }
        assert_eq!(hotp_verify(k, "969429", 0), Some(4));
        assert_eq!(hotp_verify(k, "520489", 0), Some(10));
        assert_eq!(
            hotp_verify(k, "755224", 1),
            None,
            "counter only moves forward"
        );
    }

    #[test]
    fn rfc6238_vectors() {
        let k = b"12345678901234567890";
        // RFC 6238 appendix B (SHA-1), last 6 of the 8 digits.
        for (t, w) in [
            (59i64, "94287082"),
            (1111111109, "07081804"),
            (1234567890, "89005924"),
            (2000000000, "69279037"),
        ] {
            assert_eq!(hotp(k, (t / 30) as u64, 8), w);
            let six = &w[2..];
            let step = totp_verify(k, six, t, 0).unwrap();
            assert_eq!(totp_verify(k, six, t, step), None, "replay refused");
        }
    }

    #[test]
    fn base32_round_trip() {
        let d = b"12345678901234567890";
        let s = base32_encode(d);
        assert_eq!(s, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        assert_eq!(base32_decode(&s.to_lowercase()).unwrap(), d);
        assert!(base32_decode("not base32!").is_none());
    }
}
