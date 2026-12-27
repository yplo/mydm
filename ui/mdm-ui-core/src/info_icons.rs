// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The icons of the information window's tabs and rows on older Windows and Xfce, drawn in code from lines
//! and arcs at any size (Windows 7 has no icon font, and GTK 4 can't draw every icon of Xfce's themes). Names are `crate::info::ICONS`; the
//! WinUI 3 window shows the same names from Windows' own icon font.

/// A stroke in a unit square, y down.
enum S {
    /// A line through these points.
    P(&'static [(f32, f32)]),
    /// Part of an ellipse: centre, radii, from and to in degrees (0 right, 90 down).
    A(f32, f32, f32, f32, f32, f32),
    /// A filled dot: centre, radius.
    D(f32, f32, f32),
}
use S::{A, D, P};

const RING: S = A(0.5, 0.5, 0.4, 0.4, 0.0, 360.0);

fn strokes(name: &str) -> &'static [S] {
    match name {
        "status" => &[RING, P(&[(0.31, 0.52), (0.45, 0.66), (0.7, 0.37)])],
        "gear" => &[
            A(0.5, 0.5, 0.13, 0.13, 0.0, 360.0),
            A(0.5, 0.5, 0.3, 0.3, 0.0, 360.0),
            P(&[(0.5, 0.2), (0.5, 0.08)]),
            P(&[(0.5, 0.8), (0.5, 0.92)]),
            P(&[(0.2, 0.5), (0.08, 0.5)]),
            P(&[(0.8, 0.5), (0.92, 0.5)]),
            P(&[(0.29, 0.29), (0.2, 0.2)]),
            P(&[(0.71, 0.71), (0.8, 0.8)]),
            P(&[(0.71, 0.29), (0.8, 0.2)]),
            P(&[(0.29, 0.71), (0.2, 0.8)]),
        ],
        "sync" => &[
            A(0.5, 0.5, 0.34, 0.34, 195.0, 340.0),
            P(&[(0.84, 0.16), (0.84, 0.39), (0.61, 0.39)]),
            A(0.5, 0.5, 0.34, 0.34, 15.0, 160.0),
            P(&[(0.16, 0.84), (0.16, 0.61), (0.39, 0.61)]),
        ],
        "info" => &[RING, P(&[(0.5, 0.47), (0.5, 0.71)]), D(0.5, 0.31, 0.055)],
        "clock" => &[RING, P(&[(0.5, 0.25), (0.5, 0.5), (0.67, 0.6)])],
        "warning" => &[
            P(&[(0.5, 0.13), (0.93, 0.87), (0.07, 0.87), (0.5, 0.13)]),
            P(&[(0.5, 0.4), (0.5, 0.61)]),
            D(0.5, 0.74, 0.05),
        ],
        "server" => &[
            P(&[
                (0.13, 0.13),
                (0.87, 0.13),
                (0.87, 0.44),
                (0.13, 0.44),
                (0.13, 0.13),
            ]),
            P(&[
                (0.13, 0.56),
                (0.87, 0.56),
                (0.87, 0.87),
                (0.13, 0.87),
                (0.13, 0.56),
            ]),
            D(0.3, 0.285, 0.05),
            D(0.3, 0.715, 0.05),
        ],
        "device" => &[
            P(&[
                (0.09, 0.16),
                (0.91, 0.16),
                (0.91, 0.68),
                (0.09, 0.68),
                (0.09, 0.16),
            ]),
            P(&[(0.5, 0.68), (0.5, 0.86)]),
            P(&[(0.29, 0.86), (0.71, 0.86)]),
        ],
        "policy" => &[
            P(&[
                (0.2, 0.09),
                (0.8, 0.09),
                (0.8, 0.91),
                (0.2, 0.91),
                (0.2, 0.09),
            ]),
            P(&[(0.35, 0.31), (0.65, 0.31)]),
            P(&[(0.35, 0.5), (0.65, 0.5)]),
            P(&[(0.35, 0.69), (0.53, 0.69)]),
        ],
        "tag" => &[
            P(&[
                (0.1, 0.1),
                (0.5, 0.1),
                (0.91, 0.51),
                (0.51, 0.91),
                (0.1, 0.5),
                (0.1, 0.1),
            ]),
            D(0.31, 0.31, 0.06),
        ],
        "phone" => &[
            P(&[
                (0.27, 0.08),
                (0.73, 0.08),
                (0.73, 0.92),
                (0.27, 0.92),
                (0.27, 0.08),
            ]),
            P(&[(0.44, 0.78), (0.56, 0.78)]),
        ],
        "mail" => &[
            P(&[
                (0.09, 0.2),
                (0.91, 0.2),
                (0.91, 0.8),
                (0.09, 0.8),
                (0.09, 0.2),
            ]),
            P(&[(0.09, 0.23), (0.5, 0.56), (0.91, 0.23)]),
        ],
        "web" => &[
            RING,
            A(0.5, 0.5, 0.17, 0.4, 0.0, 360.0),
            P(&[(0.1, 0.5), (0.9, 0.5)]),
        ],
        "app" => &[
            P(&[
                (0.12, 0.12),
                (0.42, 0.12),
                (0.42, 0.42),
                (0.12, 0.42),
                (0.12, 0.12),
            ]),
            P(&[
                (0.58, 0.12),
                (0.88, 0.12),
                (0.88, 0.42),
                (0.58, 0.42),
                (0.58, 0.12),
            ]),
            P(&[
                (0.12, 0.58),
                (0.42, 0.58),
                (0.42, 0.88),
                (0.12, 0.88),
                (0.12, 0.58),
            ]),
            P(&[
                (0.58, 0.58),
                (0.88, 0.58),
                (0.88, 0.88),
                (0.58, 0.88),
                (0.58, 0.58),
            ]),
        ],
        "certificate" => &[
            A(0.5, 0.36, 0.27, 0.27, 0.0, 360.0),
            D(0.5, 0.36, 0.09),
            P(&[
                (0.34, 0.6),
                (0.3, 0.92),
                (0.5, 0.79),
                (0.7, 0.92),
                (0.66, 0.6),
            ]),
        ],
        "shield" => &[
            P(&[
                (0.5, 0.07),
                (0.86, 0.2),
                (0.86, 0.5),
                (0.74, 0.74),
                (0.5, 0.93),
                (0.26, 0.74),
                (0.14, 0.5),
                (0.14, 0.2),
                (0.5, 0.07),
            ]),
            P(&[(0.34, 0.5), (0.46, 0.62), (0.67, 0.37)]),
        ],
        "lock" => &[
            P(&[
                (0.18, 0.44),
                (0.82, 0.44),
                (0.82, 0.91),
                (0.18, 0.91),
                (0.18, 0.44),
            ]),
            A(0.5, 0.42, 0.2, 0.32, 180.0, 360.0),
            D(0.5, 0.67, 0.06),
        ],
        "update" => &[
            P(&[(0.5, 0.09), (0.5, 0.63)]),
            P(&[(0.28, 0.42), (0.5, 0.63), (0.72, 0.42)]),
            P(&[(0.12, 0.66), (0.12, 0.89), (0.88, 0.89), (0.88, 0.66)]),
        ],
        "network" => &[
            D(0.5, 0.8, 0.07),
            A(0.5, 0.8, 0.24, 0.24, 225.0, 315.0),
            A(0.5, 0.8, 0.42, 0.42, 225.0, 315.0),
            A(0.5, 0.8, 0.6, 0.6, 225.0, 315.0),
        ],
        "picture" => &[
            P(&[
                (0.09, 0.16),
                (0.91, 0.16),
                (0.91, 0.84),
                (0.09, 0.84),
                (0.09, 0.16),
            ]),
            D(0.31, 0.37, 0.08),
            P(&[
                (0.12, 0.76),
                (0.4, 0.5),
                (0.59, 0.68),
                (0.72, 0.56),
                (0.89, 0.72),
            ]),
        ],
        "person" => &[
            A(0.5, 0.29, 0.19, 0.19, 0.0, 360.0),
            A(0.5, 0.9, 0.36, 0.32, 180.0, 360.0),
            P(&[(0.14, 0.9), (0.86, 0.9)]),
        ],
        "terminal" => &[
            P(&[
                (0.08, 0.15),
                (0.92, 0.15),
                (0.92, 0.85),
                (0.08, 0.85),
                (0.08, 0.15),
            ]),
            P(&[(0.25, 0.34), (0.42, 0.5), (0.25, 0.66)]),
            P(&[(0.52, 0.67), (0.74, 0.67)]),
        ],
        "storage" => &[
            A(0.5, 0.22, 0.36, 0.13, 0.0, 360.0),
            A(0.5, 0.5, 0.36, 0.13, 0.0, 180.0),
            A(0.5, 0.78, 0.36, 0.13, 0.0, 180.0),
            P(&[(0.14, 0.22), (0.14, 0.78)]),
            P(&[(0.86, 0.22), (0.86, 0.78)]),
        ],
        "bookmark" => &[P(&[
            (0.24, 0.09),
            (0.76, 0.09),
            (0.76, 0.91),
            (0.5, 0.69),
            (0.24, 0.91),
            (0.24, 0.09),
        ])],
        "game" => &[
            P(&[
                (0.07, 0.26),
                (0.93, 0.26),
                (0.93, 0.76),
                (0.07, 0.76),
                (0.07, 0.26),
            ]),
            P(&[(0.31, 0.39), (0.31, 0.63)]),
            P(&[(0.19, 0.51), (0.43, 0.51)]),
            D(0.63, 0.6, 0.055),
            D(0.77, 0.43, 0.055),
        ],
        "code" => &[
            P(&[(0.31, 0.25), (0.08, 0.5), (0.31, 0.75)]),
            P(&[(0.69, 0.25), (0.92, 0.5), (0.69, 0.75)]),
            P(&[(0.58, 0.18), (0.42, 0.82)]),
        ],
        _ => &[],
    }
}

/// Distance from (x, y) to the segment a-b.
fn seg(x: f32, y: f32, a: (f32, f32), b: (f32, f32)) -> f32 {
    let (dx, dy) = (b.0 - a.0, b.1 - a.1);
    let len = (dx * dx + dy * dy).max(1e-9);
    let t = (((x - a.0) * dx + (y - a.1) * dy) / len).clamp(0.0, 1.0);
    ((x - a.0 - t * dx).powi(2) + (y - a.1 - t * dy).powi(2)).sqrt()
}

/// Every stroke as segments, and the dots.
type Shape = (Vec<((f32, f32), (f32, f32))>, Vec<(f32, f32, f32)>);

/// `width` is the line's width in pixels. Up to 32 pixels every point goes to the pixels' own grid,
/// so that straight lines are sharp instead of spread over two rows (owner, 25 Dec 2026).
fn shape(name: &str, s: f32, width: f32) -> Shape {
    let shift = if width as i32 % 2 == 1 { 0.5 } else { 0.0 };
    let grid = |v: f32| match s <= 32.0 {
        true => ((v * s - shift).round() + shift) / s,
        false => v,
    };
    // A curve's outermost points also lie on that grid, seen from its middle.
    let radius = |c: f32, r: f32| (grid(c + r) - grid(c)).max(1.0 / s);
    let (mut lines, mut dots) = (vec![], vec![]);
    for stroke in strokes(name) {
        match *stroke {
            P(pts) => lines.extend(pts.windows(2).map(|w| {
                let at = |p: (f32, f32)| (grid(p.0), grid(p.1));
                (at(w[0]), at(w[1]))
            })),
            D(x, y, r) => dots.push((grid(x), grid(y), r.max(width * 0.6 / s))),
            A(cx, cy, rx, ry, from, to) => {
                let (rx, ry) = (radius(cx, rx), radius(cy, ry));
                let (cx, cy) = (grid(cx), grid(cy));
                let n = (((to - from) / 15.0).ceil() as usize).max(1);
                let at = |i: usize| {
                    let a = (from + (to - from) * i as f32 / n as f32).to_radians();
                    (cx + rx * a.cos(), cy + ry * a.sin())
                };
                lines.extend((0..n).map(|i| (at(i), at(i + 1))));
            }
        }
    }
    (lines, dots)
}

/// The icon in one colour, as an image list wants it: BGRA with premultiplied alpha, rows top to
/// bottom. An unknown name gives an empty picture.
pub fn render(name: &str, size: u32, rgb: (u8, u8, u8)) -> Vec<u8> {
    let s = size as f32;
    let width = match size {
        0..=32 => (s * 0.075).round().max(1.0),
        _ => s * 0.075,
    };
    let (lines, dots) = shape(name, s, width);
    // A little more than its width, so that slanted lines are as dark as straight ones.
    let half = (width + 0.2) / 2.0;
    let mut out = Vec::with_capacity((size * size * 4) as usize);
    for y in 0..size {
        for x in 0..size {
            let (u, v) = ((x as f32 + 0.5) / s, (y as f32 + 0.5) / s);
            let line = lines.iter().map(|&(a, b)| seg(u, v, a, b) * s - half);
            // Not `hypot`: it asks for glibc 2.35, and RHEL 9 has 2.34.
            let far = |x: f32, y: f32| (x * x + y * y).sqrt();
            let dot = dots.iter().map(|&(a, b, r)| (far(u - a, v - b) - r) * s);
            let d = line.chain(dot).fold(f32::MAX, f32::min);
            let alpha = (0.5 - d).clamp(0.0, 1.0);
            let ch = |c: u8| (c as f32 * alpha).round() as u8;
            out.extend_from_slice(&[ch(rgb.2), ch(rgb.1), ch(rgb.0), ch(255)]);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_icon_is_drawn_and_differs() {
        let mut seen = std::collections::HashSet::new();
        for name in crate::info::ICONS {
            let px = render(name, 16, (0, 0x66, 0xcc));
            assert_eq!(px.len(), 16 * 16 * 4);
            let inked = px.chunks(4).filter(|p| p[3] > 128).count();
            assert!((12..200).contains(&inked), "{name}: {inked} pixels");
            // Premultiplied: no channel above its alpha.
            assert!(px.chunks(4).all(|p| p[..3].iter().all(|c| *c <= p[3])));
            assert!(seen.insert(px), "{name} looks like another icon");
        }
        assert!(render("nope", 16, (1, 2, 3)).iter().all(|b| *b == 0));
    }
}
