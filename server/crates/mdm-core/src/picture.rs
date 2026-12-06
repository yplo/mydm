// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Square account pictures from decoded pixels (docs/design/user-settings-sync.md, "Pictures"):
//! the centre square of an RGBA picture scaled to one size by averaging the source pixels each
//! target pixel covers. Shared by `mydm-sync`, which syncs the account picture at 448 × 448, and
//! the agent service, which writes the sizes Windows keeps. No image library: callers decode and
//! encode.

/// The sizes Windows keeps an account picture in (`Image<size>` values).
pub const WINDOWS_SIZES: [u32; 11] = [32, 40, 48, 64, 96, 192, 208, 240, 424, 448, 1080];

/// The size an account picture is synced at.
pub const SYNC_SIZE: u32 = 448;

/// The centre square of `rgba` (`w` × `h`, 4 bytes a pixel) scaled to `size` × `size`. `None`
/// when the buffer doesn't match its size or a side is 0.
pub fn square(rgba: &[u8], w: u32, h: u32, size: u32) -> Option<Vec<u8>> {
    let (w, h, size) = (w as usize, h as usize, size as usize);
    if w == 0 || h == 0 || size == 0 || rgba.len() != w.checked_mul(h)?.checked_mul(4)? {
        return None;
    }
    let side = w.min(h);
    let (x0, y0) = ((w - side) / 2, (h - side) / 2);
    let mut out = vec![0u8; size * size * 4];
    for ty in 0..size {
        // Source rows this target row covers (at least one).
        let sy0 = y0 + ty * side / size;
        let sy1 = (y0 + (ty + 1) * side / size).max(sy0 + 1);
        for tx in 0..size {
            let sx0 = x0 + tx * side / size;
            let sx1 = (x0 + (tx + 1) * side / size).max(sx0 + 1);
            let mut acc = [0u64; 4];
            for sy in sy0..sy1 {
                for sx in sx0..sx1 {
                    let i = (sy * w + sx) * 4;
                    for c in 0..4 {
                        acc[c] += rgba[i + c] as u64;
                    }
                }
            }
            let n = ((sy1 - sy0) * (sx1 - sx0)) as u64;
            let o = (ty * size + tx) * 4;
            for c in 0..4 {
                out[o + c] = ((acc[c] + n / 2) / n) as u8;
            }
        }
    }
    Some(out)
}

/// RGB (3 bytes a pixel) to RGBA, opaque.
pub fn rgb_to_rgba(rgb: &[u8]) -> Vec<u8> {
    rgb.as_chunks::<3>()
        .0
        .iter()
        .flat_map(|p| [p[0], p[1], p[2], 255])
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn centre_square_scaled() {
        // 4 × 2: left column red, then two white columns, right column blue.
        let mut px = vec![];
        for _ in 0..2 {
            px.extend([
                255, 0, 0, 255, 255, 255, 255, 255, 255, 255, 255, 255, 0, 0, 255, 255,
            ]);
        }
        // The centre 2 × 2 is white; scaled down to 1 × 1 it stays white, up to 4 × 4 too.
        assert_eq!(square(&px, 4, 2, 1).unwrap(), vec![255, 255, 255, 255]);
        let up = square(&px, 4, 2, 4).unwrap();
        assert_eq!(up.len(), 64);
        assert!(up.iter().all(|&b| b == 255));
        // Averaging: a 2 × 2 checker scaled to one pixel is grey.
        let checker = [
            0, 0, 0, 255, 255, 255, 255, 255, 255, 255, 255, 255, 0, 0, 0, 255,
        ];
        assert_eq!(square(&checker, 2, 2, 1).unwrap(), vec![128, 128, 128, 255]);
        assert!(square(&checker, 3, 2, 1).is_none());
        assert!(square(&checker, 2, 2, 0).is_none());
        assert_eq!(rgb_to_rgba(&[1, 2, 3]), vec![1, 2, 3, 255]);
    }
}
