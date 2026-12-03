// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Argon2id password hashes with a scheme prefix (`a2id$<PHC string>`), so the parameters can be
//! raised later and old hashes still verify. The same format as local console accounts
//! (`mdm-api/src/accounts.rs`); here for device users (PLAN.md, "User sign-in on enrolled devices
//! and kiosk hardening").

use argon2::password_hash::{
    rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString,
};
use argon2::Argon2;

pub fn hash(pw: &str) -> String {
    let salt = SaltString::generate(&mut OsRng);
    let phc = Argon2::default()
        .hash_password(pw.as_bytes(), &salt)
        .expect("argon2")
        .to_string();
    format!("a2id${phc}")
}

pub fn verify(pw: &str, stored: &str) -> bool {
    let Some(phc) = stored.strip_prefix("a2id$") else {
        return false;
    };
    PasswordHash::new(phc)
        .is_ok_and(|h| Argon2::default().verify_password(pw.as_bytes(), &h).is_ok())
}

/// Spent when there is no hash to check (unknown user, no password set), so the time taken
/// doesn't tell those cases apart from a wrong password.
pub fn dummy_verify(pw: &str) {
    static DUMMY: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    let h = DUMMY.get_or_init(|| hash("dummy-password-for-timing"));
    let _ = verify(pw, h);
}

#[cfg(test)]
mod tests {
    #[test]
    fn round_trip() {
        let h = super::hash("correct horse");
        assert!(h.starts_with("a2id$$argon2id$"));
        assert!(super::verify("correct horse", &h));
        assert!(!super::verify("wrong", &h));
        assert!(!super::verify("correct horse", "plain"));
    }
}
