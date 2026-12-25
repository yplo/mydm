// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The tray icon, drawn in code at any size: a coloured disc with a white mark. Green with a
//! check (meets policy), amber with "!" (needs attention), blue with dots (syncing or checking),
//! grey with a dash (not enrolled, agent not running).

use mdm_ui_core::text::Tone;

/// RGBA, straight (not premultiplied) alpha, rows top to bottom.
pub fn render(size: u32, tone: Tone) -> Vec<u8> {
    let (r, g, b) = match tone {
        Tone::Good => (0x1e, 0x8e, 0x3e),
        Tone::Attention => (0xd9, 0x77, 0x06),
        Tone::Busy => (0x25, 0x63, 0xeb),
        Tone::Off => (0x6b, 0x72, 0x80),
    };
    let s = size as f32;
    let c = s / 2.0;
    let radius = s * 0.49;
    // At least two whole pixels, or the mark is a blur at 16 (owner, 25 Dec 2026).
    let stroke = (s * 0.125).max(2.0);
    let mut out = Vec::with_capacity((size * size * 4) as usize);
    for y in 0..size {
        for x in 0..size {
            let (px, py) = (x as f32 + 0.5, y as f32 + 0.5);
            let disc = cover(dist(px, py, c, c) - radius);
            // The mark, in units of the icon size (0..1).
            let (u, v) = (px / s, py / s);
            let d_mark = match tone {
                Tone::Good => {
                    seg(u, v, 0.27, 0.52, 0.43, 0.68).min(seg(u, v, 0.43, 0.68, 0.74, 0.34))
                }
                Tone::Attention => {
                    seg(u, v, 0.5, 0.25, 0.5, 0.54).min(dist(u, v, 0.5, 0.77) - 0.015)
                }
                Tone::Busy => {
                    dist(u, v, 0.25, 0.5)
                        .min(dist(u, v, 0.5, 0.5))
                        .min(dist(u, v, 0.75, 0.5))
                        - 0.02
                }
                Tone::Off => seg(u, v, 0.28, 0.5, 0.72, 0.5),
            } * s;
            let mark = cover(d_mark - stroke / 2.0);
            // White mark over the disc.
            let a = disc;
            let blend = |ch: u8| (ch as f32 * (1.0 - mark) + 255.0 * mark).round() as u8;
            out.extend_from_slice(&[blend(r), blend(g), blend(b), (a * 255.0).round() as u8]);
        }
    }
    out
}

/// Pixel coverage from a signed distance in pixels.
fn cover(d: f32) -> f32 {
    (0.5 - d).clamp(0.0, 1.0)
}

fn dist(x: f32, y: f32, cx: f32, cy: f32) -> f32 {
    ((x - cx).powi(2) + (y - cy).powi(2)).sqrt()
}

/// Distance from (x, y) to the segment (ax, ay)-(bx, by).
fn seg(x: f32, y: f32, ax: f32, ay: f32, bx: f32, by: f32) -> f32 {
    let (dx, dy) = (bx - ax, by - ay);
    let t = (((x - ax) * dx + (y - ay) * dy) / (dx * dx + dy * dy)).clamp(0.0, 1.0);
    dist(x, y, ax + t * dx, ay + t * dy)
}

/// ARGB32 in network byte order, as StatusNotifierItem wants it.
#[cfg_attr(windows, allow(dead_code))]
pub fn argb(size: u32, tone: Tone) -> Vec<u8> {
    render(size, tone)
        .chunks(4)
        .flat_map(|p| [p[3], p[0], p[1], p[2]])
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn centre_is_white_mark_and_corner_clear() {
        let px = render(32, Tone::Off);
        let at = |x: usize, y: usize| &px[(y * 32 + x) * 4..(y * 32 + x) * 4 + 4];
        assert_eq!(at(0, 0)[3], 0);
        assert_eq!(at(16, 16), &[255, 255, 255, 255]);
        assert_eq!(argb(16, Tone::Good).len(), 16 * 16 * 4);
    }
}
