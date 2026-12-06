// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Codes and loopback addresses of the sign-in broker (contract §34;
//! docs/design/identity-sso-and-sign-in-security.md, "One web sign-in for every device flow"),
//! shared by the server, which makes and reads the codes, and the agents, which show them.

use rand::Rng;

/// Code letters: no `0 O 1 I L`, so a code read aloud or typed from a phone can't be mistaken.
pub const CODE_ALPHABET: &[u8] = b"ABCDEFGHJKMNPQRSTUVWXYZ23456789";
/// Characters in a code (31^8, about 8.5e11 codes).
pub const CODE_LEN: usize = 8;
/// How long a request stays open (minutes).
pub const REQUEST_MINUTES: i64 = 10;
/// How long a ticket can be used after the device collected it (seconds).
pub const TICKET_SECS: i64 = 120;

/// A new random code.
pub fn new_code() -> String {
    let mut rng = rand::rngs::OsRng;
    (0..CODE_LEN)
        .map(|_| CODE_ALPHABET[rng.gen_range(0..CODE_ALPHABET.len())] as char)
        .collect()
}

/// A code as people type it (`abcd-efgh`, spaces) in its stored form, or `None` if it can't be one.
pub fn normalize_code(s: &str) -> Option<String> {
    let c: String = s
        .chars()
        .filter(|c| !matches!(c, '-' | ' '))
        .map(|c| c.to_ascii_uppercase())
        .collect();
    (c.len() == CODE_LEN && c.bytes().all(|b| CODE_ALPHABET.contains(&b))).then_some(c)
}

/// `ABCDEFGH` shown as `ABCD-EFGH`.
pub fn display_code(code: &str) -> String {
    if code.len() == CODE_LEN && code.is_ascii() {
        format!("{}-{}", &code[..4], &code[4..])
    } else {
        code.to_string()
    }
}

/// Whether `uri` is a loopback address the page may send the browser back to: `http` on
/// `127.0.0.1`, `[::1]` or `localhost` with a port, no user info, no fragment.
pub fn is_loopback_redirect(uri: &str) -> bool {
    let Some(rest) = uri.strip_prefix("http://") else {
        return false;
    };
    if uri.len() > 200 || uri.contains('#') || uri.contains('@') || uri.contains('\\') {
        return false;
    }
    let authority = rest.split('/').next().unwrap_or_default();
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (h, p),
        None => return false,
    };
    matches!(host, "127.0.0.1" | "[::1]" | "localhost")
        && !port.is_empty()
        && port.parse::<u16>().is_ok_and(|p| p > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_round_trip_and_avoid_look_alikes() {
        for _ in 0..200 {
            let c = new_code();
            assert_eq!(c.len(), CODE_LEN);
            assert!(!c.contains(['0', 'O', '1', 'I', 'L']));
            assert_eq!(normalize_code(&display_code(&c).to_lowercase()), Some(c));
        }
        assert_eq!(normalize_code("ABCD-EFG0"), None);
        assert_eq!(normalize_code("ABCDEFG"), None);
    }

    #[test]
    fn only_loopback_redirects() {
        assert!(is_loopback_redirect("http://127.0.0.1:50123/done"));
        assert!(is_loopback_redirect("http://[::1]:8000/"));
        assert!(is_loopback_redirect("http://localhost:9/x?y=1"));
        for bad in [
            "https://127.0.0.1:5/",
            "http://127.0.0.1/",
            "http://evil.example:80/",
            "http://127.0.0.1.evil.example:80/",
            "http://user@127.0.0.1:80/",
            "http://127.0.0.1:80/#x",
            "javascript:alert(1)",
        ] {
            assert!(!is_loopback_redirect(bad), "{bad}");
        }
    }
}
