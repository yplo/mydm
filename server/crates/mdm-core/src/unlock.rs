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
pub const ACTIONS: &[&str] = &["exit_kiosk", "unenroll", "reset_passcode", "exit_lost_mode"];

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
    fn lockout_doubles_to_an_hour() {
        assert_eq!(lockout_secs(4, 5), 0);
        assert_eq!(lockout_secs(5, 5), 60);
        assert_eq!(lockout_secs(6, 5), 120);
        assert_eq!(lockout_secs(20, 5), 3600);
    }
}
