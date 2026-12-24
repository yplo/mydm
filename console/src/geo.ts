// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
/** The arithmetic of the location map (docs/contracts/v1.md §42.4): Web Mercator, what to show at
 * once, points that lie on top of each other, and the scale bar. No map tiles: the console never
 * calls the internet. */

export interface Spot {
  key: string;
  lat: number;
  lon: number;
  accuracyM?: number | null;
  label: string;
}

/** A square piece of the world: its middle and side, in Mercator units (the world is 1 wide). */
export interface View {
  x: number;
  y: number;
  side: number;
}

const EARTH_M = 40_075_017;
const MAX_LAT = 85.05;
/** The closest and the widest view. */
const MIN_SIDE = 60 / EARTH_M;
const MAX_SIDE = 1;

/** Mercator position, `lon` taken on the side of the date line nearer to `nearLon`. */
export function project(lat: number, lon: number, nearLon = lon): { x: number; y: number } {
  const l = lon - Math.round((lon - nearLon) / 360) * 360;
  const r = (Math.max(-MAX_LAT, Math.min(MAX_LAT, lat)) * Math.PI) / 180;
  return { x: l / 360 + 0.5, y: 0.5 - Math.log(Math.tan(Math.PI / 4 + r / 2)) / (2 * Math.PI) };
}

/** Metres on the ground that one Mercator unit covers at this height of the map. */
export function metresPerUnit(y: number): number {
  return EARTH_M / Math.cosh((0.5 - y) * 2 * Math.PI);
}

const clampSide = (s: number) => Math.max(MIN_SIDE, Math.min(MAX_SIDE, s));

/** The view that shows every point with its accuracy circle and some room; at least 200 m wide. */
export function fit(points: { x: number; y: number; accuracyM?: number | null }[]): View {
  if (!points.length) return { x: 0.5, y: 0.5, side: 1 };
  let [x0, x1, y0, y1] = [Infinity, -Infinity, Infinity, -Infinity];
  for (const p of points) {
    const r = (p.accuracyM ?? 0) / metresPerUnit(p.y);
    x0 = Math.min(x0, p.x - r);
    x1 = Math.max(x1, p.x + r);
    y0 = Math.min(y0, p.y - r);
    y1 = Math.max(y1, p.y + r);
  }
  const y = (y0 + y1) / 2;
  return { x: (x0 + x1) / 2, y, side: clampSide(Math.max((x1 - x0) * 1.25, (y1 - y0) * 1.25, 200 / metresPerUnit(y))) };
}

/** Closer (`factor` below 1) or further, around the middle. */
export function zoom(v: View, factor: number): View {
  return { ...v, side: clampSide(v.side * factor) };
}

/** A round length for the scale bar, at most `maxPx` long. */
export function scaleBar(v: View, sizePx: number, maxPx = 120): { metres: number; px: number } {
  const perPx = (metresPerUnit(v.y) * v.side) / sizePx;
  const max = perPx * maxPx;
  const ten = 10 ** Math.floor(Math.log10(max));
  const metres = [5, 2, 1].map((n) => n * ten).find((m) => m <= max) ?? ten;
  return { metres, px: metres / perPx };
}

/** Points closer than `gap` pixels to a group's first point join it, in their order. */
export function groupSpots<T extends { px: number; py: number }>(points: T[], gap: number): T[][] {
  const groups: T[][] = [];
  for (const p of points) {
    const g = groups.find((g) => Math.hypot(g[0]!.px - p.px, g[0]!.py - p.py) < gap);
    if (g) g.push(p);
    else groups.push([p]);
  }
  return groups;
}
