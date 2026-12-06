// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Offline unlock codes `unlock@1` (docs/contracts/v1.md §10; PLAN.md,
//! "Android kiosk mode and QR provisioning" → offline unlock).
//!
//! The console and the device compute the same 8-digit response from the
//! per-device offline secret, so it works with no network on either side.

use hmac::{Hmac, Mac};
use sha2::Sha256;

pub const UNLOCK_FORMAT: &str = "unlock@1";
pub const CODE_DIGITS: u32 = 8;

/// Actions an offline code may authorise (v1). Unknown actions are refused.
pub const ACTIONS: &[&str] = &[
    "exit_kiosk",
    "unenroll",
    "reset_passcode",
    "exit_lost_mode",
    // One sign-in of one account without its second factor (contract §35).
    "bypass_signin_factor",
];

/// The 8-digit response for one device, action and challenge.
pub fn unlock_code(secret: &[u8], device_id: &str, action: &str, challenge: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).expect("HMAC takes any key length");
    mac.update(format!("{UNLOCK_FORMAT}\n{device_id}\n{action}\n{challenge}").as_bytes());
    let h = mac.finalize().into_bytes();
    let off = (h[31] & 0x0f) as usize;
    let bin = (u32::from(h[off] & 0x7f) << 24)
        | (u32::from(h[off + 1]) << 16)
        | (u32::from(h[off + 2]) << 8)
        | u32::from(h[off + 3]);
    format!(
        "{:0width$}",
        bin % 10u32.pow(CODE_DIGITS),
        width = CODE_DIGITS as usize
    )
}

/// Constant-time check of a code typed on the device.
pub fn verify_code(
    secret: &[u8],
    device_id: &str,
    action: &str,
    challenge: &str,
    code: &str,
) -> bool {
    ACTIONS.contains(&action)
        && crate::secrets::constant_time_eq(
            unlock_code(secret, device_id, action, challenge).as_bytes(),
            code.trim().as_bytes(),
        )
}

// ---- Break-glass codes (docs/contracts/v1.md §27.3) ----

pub const BREAKGLASS_FORMAT: &str = "breakglass@1";
/// Characters of a break-glass code (Crockford base32, 5 bits each: 100 bits).
pub const BREAKGLASS_LEN: usize = 20;
const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// A fresh break-glass code, normalised (20 characters, no separators).
pub fn breakglass_new() -> String {
    use rand::Rng;
    let mut r = rand::rngs::OsRng;
    (0..BREAKGLASS_LEN)
        .map(|_| CROCKFORD[r.gen_range(0..32)] as char)
        .collect()
}

/// A typed code in its normal form: case-insensitive, `-` and spaces ignored, `I`/`L` read as
/// `1` and `O` as `0` (Crockford). `None` when it isn't 20 such characters.
pub fn breakglass_normalise(typed: &str) -> Option<String> {
    let mut out = String::with_capacity(BREAKGLASS_LEN);
    for c in typed.chars() {
        let c = match c.to_ascii_uppercase() {
            '-' | ' ' => continue,
            'I' | 'L' => '1',
            'O' => '0',
            c => c,
        };
        if !CROCKFORD.contains(&(c as u32 as u8)) || !c.is_ascii() {
            return None;
        }
        out.push(c);
    }
    (out.len() == BREAKGLASS_LEN).then_some(out)
}

/// The code as shown to people: four groups of five.
pub fn breakglass_display(code: &str) -> String {
    code.as_bytes()
        .chunks(5)
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect::<Vec<_>>()
        .join("-")
}

/// What the device keeps of a code: hex SHA-256 of
/// `"breakglass@1\n" + device_id + "\n" + action + "\n" + normalised code`.
pub fn breakglass_hash(device_id: &str, action: &str, code: &str) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(
        format!("{BREAKGLASS_FORMAT}\n{device_id}\n{action}\n{code}").as_bytes(),
    ))
}

/// Constant-time check of a typed break-glass code against the stored hash.
pub fn breakglass_verify(stored_hash: &str, device_id: &str, action: &str, typed: &str) -> bool {
    let Some(code) = breakglass_normalise(typed) else {
        return false;
    };
    ACTIONS.contains(&action)
        && crate::secrets::constant_time_eq(
            breakglass_hash(device_id, action, &code).as_bytes(),
            stored_hash.as_bytes(),
        )
}

/// Lockout after `failures` wrong codes (contract: 5 free tries, then 1 minute
/// doubling up to 1 hour). Returns seconds to wait.
pub fn lockout_secs(failures: u32, free_tries: u32) -> u64 {
    if failures < free_tries {
        return 0;
    }
    let steps = (failures - free_tries).min(6);
    (60u64 << steps).min(3600)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_shape_and_binding() {
        let s = [7u8; 32];
        let d = "00000000-0000-0000-0000-0000000000aa";
        let c = unlock_code(&s, d, "exit_kiosk", "12345678");
        assert_eq!(c.len(), 8);
        assert!(c.chars().all(|c| c.is_ascii_digit()));
        assert!(verify_code(&s, d, "exit_kiosk", "12345678", &c));
        assert!(!verify_code(&s, d, "unenroll", "12345678", &c));
        assert!(!verify_code(&s, d, "exit_kiosk", "12345679", &c));
        assert!(!verify_code(&[8u8; 32], d, "exit_kiosk", "12345678", &c));
        assert!(!verify_code(
            &s,
            d,
            "format_disk",
            "12345678",
            &unlock_code(&s, d, "format_disk", "12345678")
        ));
    }

    #[test]
    fn breakglass_codes() {
        let c = breakglass_new();
        assert_eq!(c.len(), BREAKGLASS_LEN);
        assert_eq!(breakglass_normalise(&c).as_deref(), Some(c.as_str()));
        let shown = breakglass_display(&c);
        assert_eq!(shown.len(), 23);
        let d = "00000000-0000-0000-0000-0000000000aa";
        let h = breakglass_hash(d, "unenroll", &c);
        assert!(breakglass_verify(&h, d, "unenroll", &shown.to_lowercase()));
        assert!(breakglass_verify(
            &h,
            d,
            "unenroll",
            &shown.replace('-', " ")
        ));
        assert!(!breakglass_verify(&h, d, "exit_kiosk", &c));
        assert!(!breakglass_verify(&h, "other", "unenroll", &c));
        assert!(!breakglass_verify(&h, d, "unenroll", &c[..19]));
        assert_eq!(
            breakglass_normalise("ol1i0-ABCDE-FGHJK-MNPQR").as_deref(),
            Some("01110ABCDEFGHJKMNPQR")
        );
        assert!(breakglass_normalise("UUUUU-ABCDE-FGHJK-MNPQR").is_none());
    }

    #[test]
    fn lockout_doubles_to_an_hour() {
        assert_eq!(lockout_secs(4, 5), 0);
        assert_eq!(lockout_secs(5, 5), 60);
        assert_eq!(lockout_secs(6, 5), 120);
        assert_eq!(lockout_secs(20, 5), 3600);
    }
}
