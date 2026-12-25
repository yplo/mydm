// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Pictures made small and still recognisable (owner, 25 Dec 2026): the icon sets and the apps' own
//! icons are drawn large, and plain scaling to 16 pixels leaves a blur with a wide margin. This cuts
//! the margin off, drops the soft shadow and sharpens what is left, for every set alike.

/// `px` (premultiplied BGRA, `w` x `h`) as `size` x `size` premultiplied BGRA.
pub fn small(px: &[u8], w: usize, h: usize, size: usize) -> Vec<u8> {
    let mut out = vec![0u8; size * size * 4];
    if size == 0 || px.len() < w * h * 4 {
        return out;
    }
    // The solid part, as a square around its middle.
    let (mut x0, mut y0, mut x1, mut y1) = (w, h, 0, 0);
    for y in 0..h {
        for x in 0..w {
            if px[(y * w + x) * 4 + 3] > 127 {
                (x0, y0, x1, y1) = (x0.min(x), y0.min(y), x1.max(x + 1), y1.max(y + 1));
            }
        }
    }
    if x1 == 0 {
        return out;
    }
    let side = (x1 - x0).max(y1 - y0) as f32;
    let left = (x0 + x1) as f32 / 2.0 - side / 2.0;
    let top = (y0 + y1) as f32 / 2.0 - side / 2.0;
    let step = side / size as f32;

    // Each pixel is the average of the area it covers; colours without their transparency.
    let mut p = vec![([0f32; 3], 0f32); size * size];
    for (i, o) in p.iter_mut().enumerate() {
        let (fx, fy) = (
            left + (i % size) as f32 * step,
            top + (i / size) as f32 * step,
        );
        let mut sum = [0f32; 4];
        for (y, wy) in covered(fy, fy + step, h) {
            for (x, wx) in covered(fx, fx + step, w) {
                for (c, s) in sum.iter_mut().enumerate() {
                    *s += px[(y * w + x) * 4 + c] as f32 * wx * wy;
                }
            }
        }
        if sum[3] > 0.0 {
            *o = (
                [sum[0] / sum[3], sum[1] / sum[3], sum[2] / sum[3]],
                // A shadow's faint alpha goes, an edge gets steeper.
                ((sum[3] / (255.0 * step * step) - 0.18) / 0.64).clamp(0.0, 1.0),
            );
        }
    }
    let amount = match size {
        0..=16 => 0.7,
        17..=24 => 0.5,
        _ => 0.3,
    };
    for i in 0..size * size {
        let (x, y) = (i % size, i / size);
        let (rgb, alpha) = p[i];
        let near = [
            (x > 0).then(|| i - 1),
            (x + 1 < size).then_some(i + 1),
            (y > 0).then(|| i - size),
            (y + 1 < size).then_some(i + size),
        ];
        let weight: f32 = near.iter().flatten().map(|&n| p[n].1).sum();
        for c in 0..3 {
            let mut v = rgb[c];
            if weight > 0.0 {
                let around: f32 = near.iter().flatten().map(|&n| p[n].0[c] * p[n].1).sum();
                v = (v + amount * (v - around / weight)).clamp(0.0, 1.0);
            }
            out[i * 4 + c] = (v * alpha * 255.0).round() as u8;
        }
        out[i * 4 + 3] = (alpha * 255.0).round() as u8;
    }
    out
}

/// The source pixels between `a` and `b` that exist, and how much of each lies between them.
fn covered(a: f32, b: f32, len: usize) -> impl Iterator<Item = (usize, f32)> + Clone {
    let (from, to) = (a.max(0.0).floor() as usize, b.max(0.0).ceil() as usize);
    (from..to.min(len)).map(move |i| (i, (b.min(i as f32 + 1.0) - a.max(i as f32)).max(0.0)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_small_picture_fills_its_space_without_the_shadow() {
        // 128 pixels: a blue square from 32 to 95 with a faint shadow all around it.
        let mut px = vec![0u8; 128 * 128 * 4];
        for (i, p) in px.chunks_mut(4).enumerate() {
            let inside = |v: usize| (32..96).contains(&v);
            p.copy_from_slice(if inside(i % 128) && inside(i / 128) {
                &[200, 100, 20, 255]
            } else {
                &[0, 0, 0, 30]
            });
        }
        let out = small(&px, 128, 128, 16);
        assert_eq!(out.len(), 16 * 16 * 4);
        assert!(out.chunks(4).all(|p| p == [200, 100, 20, 255]), "{out:?}");
        // The square moved to the edge of its picture stays whole.
        let edge = small(&px[..128 * 64 * 4], 128, 64, 16);
        assert_eq!(edge[(8 * 16 + 8) * 4 + 3], 255);
        assert!(small(&[0; 64], 4, 4, 16).iter().all(|b| *b == 0));
    }
}
