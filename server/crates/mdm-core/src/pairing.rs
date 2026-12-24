// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Pairing codes of waiting devices (docs/design/waiting-devices-and-pairing-codes.md): the short,
//! typed form of a one-use enrollment token. A device sends it where it sends a token.

use crate::signin::CODE_ALPHABET;
use rand::Rng;
use std::borrow::Cow;

/// Characters in a code (31^12, about 7.9e17 codes).
pub const CODE_LEN: usize = 12;

/// A new random code, in its stored form (no hyphens).
pub fn new_code() -> String {
    let mut rng = rand::rngs::OsRng;
    (0..CODE_LEN)
        .map(|_| CODE_ALPHABET[rng.gen_range(0..CODE_ALPHABET.len())] as char)
        .collect()
}

/// `ABCDEFGHJKMN` shown as `ABCD-EFGH-JKMN`.
pub fn display_code(code: &str) -> String {
    if code.len() == CODE_LEN && code.is_ascii() {
        format!("{}-{}-{}", &code[..4], &code[4..8], &code[8..])
    } else {
        code.to_string()
    }
}

/// A code as people type it (any case, hyphens, spaces) in its stored form, or `None` when it
/// can't be one.
fn normalize_code(s: &str) -> Option<String> {
    let c: String = s
        .chars()
        .filter(|c| !matches!(c, '-' | ' '))
        .map(|c| c.to_ascii_uppercase())
        .collect();
    (c.len() == CODE_LEN && c.bytes().all(|b| CODE_ALPHABET.contains(&b))).then_some(c)
}

/// The enrollment token a device sent, in the form its hash is stored for: a pairing code without
/// its hyphens, anything else exactly as sent. Full tokens carry a prefix with `_`, which no code
/// has, so they are never touched.
pub fn token_as_stored(token: &str) -> Cow<'_, str> {
    match normalize_code(token) {
        Some(c) => Cow::Owned(c),
        None => Cow::Borrowed(token),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_read_as_people_type_them() {
        for _ in 0..200 {
            let c = new_code();
            assert_eq!(c.len(), CODE_LEN);
            let shown = display_code(&c);
            assert_eq!(shown.len(), CODE_LEN + 2);
            assert_eq!(token_as_stored(&shown), c);
            assert_eq!(token_as_stored(&shown.to_lowercase()), c);
            assert_eq!(token_as_stored(&shown.replace('-', " ")), c);
        }
    }

    #[test]
    fn everything_else_stays_as_sent() {
        let long = crate::secrets::generate_secret("mdmenr");
        let short = crate::secrets::generate_short_secret("mdmenr");
        for t in [
            long.as_str(),
            short.as_str(),
            "mdmenr_ab-c",
            "abcd-efgh-jkm",
            "ABCD-EFGH-JKM0",
            "",
        ] {
            assert_eq!(token_as_stored(t), t);
        }
    }
}
