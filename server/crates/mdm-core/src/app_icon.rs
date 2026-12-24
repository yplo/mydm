// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Icons of installed apps (docs/contracts/v1.md, "Icons of installed apps"): the limits the agents
//! and the server share. An agent sends a square PNG, named by its SHA-256.

/// Largest side of a picture.
pub const MAX_PX: u32 = 128;
/// Smallest side that is still an icon.
pub const MIN_PX: u32 = 16;
/// Largest picture in bytes.
pub const MAX_BYTES: usize = 64 << 10;

/// A SHA-256 in lowercase hex.
pub fn is_hash(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Whether the start of `b` says it is a PNG within the limits. Nothing is decoded.
pub fn looks_right(b: &[u8]) -> bool {
    let side = |i: usize| {
        b.get(i..i + 4)
            .and_then(|n| n.try_into().ok())
            .map(u32::from_be_bytes)
            .is_some_and(|n| (MIN_PX..=MAX_PX).contains(&n))
    };
    b.len() <= MAX_BYTES
        && b.starts_with(b"\x89PNG\r\n\x1a\n")
        && b.get(12..16) == Some(b"IHDR")
        && side(16)
        && side(20)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_small_pngs_look_right() {
        let png = |w: u32, h: u32| {
            let mut b = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR".to_vec();
            b.extend(w.to_be_bytes());
            b.extend(h.to_be_bytes());
            b
        };
        assert!(looks_right(&png(48, 48)) && looks_right(&png(128, 16)));
        assert!(!looks_right(&png(129, 48)) && !looks_right(&png(48, 0)));
        assert!(!looks_right(b"GIF89a") && !looks_right(b""));
        let mut long = png(48, 48);
        long.resize(MAX_BYTES + 1, 0);
        assert!(!looks_right(&long));
        assert!(is_hash(&"0a".repeat(32)) && !is_hash(&"0A".repeat(32)) && !is_hash("0a"));
    }
}
