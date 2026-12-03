// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Branding images made in the browser (PLAN.md, "Branding images"): a corporate wallpaper (a soft
// gradient sky over rolling hills, drawn from a seed, with the organization's name in the middle)
// and a text logo, plus the conversions the device settings need (BMP for the Windows "About"
// logo, a size cap for uploads). Original artwork drawn from code: no image is bundled or copied.
// Pure helpers are exported for tests; the drawing takes any CanvasRenderingContext2D.

export interface Palette {
  id: string;
  /** Sky from the top down to the horizon. */
  sky: [string, string, string];
  /** Glow behind the hills. */
  glow: string;
  /** Hill colours from the back to the front (one layer each). */
  hills: string[];
  /** How much the hills roll: 1 = several crests across the picture, less = broad, gentle ones. */
  roll?: number;
  /** Soft white clouds in the sky. */
  clouds?: boolean;
}

export const PALETTES: Palette[] = [
  // Broad green hills under a blue sky with a few soft clouds: the default look.
  { id: "hills", sky: ["#1d5fc4", "#4f9be6", "#cfe6fb"], glow: "#ffffff", hills: ["#8cc66a", "#5aa83f", "#3b8a2c"], roll: 0.45, clouds: true },
  { id: "dawn", sky: ["#1f3b73", "#5d7fc0", "#f4c9a8"], glow: "#ffe2c4", hills: ["#a9bddc", "#839fcb", "#5f80b4", "#41629a", "#2a4677"] },
  { id: "meadow", sky: ["#235f86", "#78b4d3", "#eaf5e6"], glow: "#fffbe0", hills: ["#acd7b8", "#80c39c", "#56a57e", "#348160", "#1e5c43"] },
  { id: "dusk", sky: ["#2b1b4f", "#7a3f86", "#f29e7a"], glow: "#ffd1a6", hills: ["#c98db2", "#9c6195", "#71417a", "#4c2b5f", "#2f1b43"] },
  { id: "slate", sky: ["#1e293b", "#4b5b73", "#d3dbe6"], glow: "#f1f5f9", hills: ["#9aa8bc", "#78879c", "#59687e", "#3c495e", "#252f40"] },
];

/** A small symbol drawn above the name (and in logos): original line art, no trademarks. */
export type Motif = "none" | "pulse" | "book" | "bars" | "bag" | "gear" | "route" | "cloche" | "columns" | "circuit" | "train";

export interface Industry {
  id: string;
  palette: Palette;
  motif: Motif;
}

/**
 * Starting points for common industries: the same rolling-hills look in colours that suit the
 * field, with a plain line-art symbol. The organization's name stays the main mark; the symbol is
 * generic (a pulse line, not a medical cross, which is a protected emblem).
 */
export const INDUSTRIES: Industry[] = [
  { id: "general", palette: PALETTES[0], motif: "none" },
  {
    id: "healthcare",
    palette: { id: "healthcare", sky: ["#0d5c6b", "#4fb0b8", "#e3f6f3"], glow: "#ffffff", hills: ["#a8dcc9", "#6fc2a8", "#3f9e86", "#23735f"], roll: 0.55 },
    motif: "pulse",
  },
  {
    id: "education",
    palette: { id: "education", sky: ["#1f3f7a", "#6c8fd0", "#f7d9b0"], glow: "#fff1d6", hills: ["#b9d48a", "#8fbd5c", "#5f9a3a", "#3c7226"], roll: 0.5, clouds: true },
    motif: "book",
  },
  {
    id: "finance",
    palette: { id: "finance", sky: ["#0c1b3a", "#24477e", "#a9c1e0"], glow: "#dfe9f7", hills: ["#7d97bf", "#5a77a5", "#3c5986", "#243d63", "#152845"], roll: 0.7 },
    motif: "bars",
  },
  {
    id: "retail",
    palette: { id: "retail", sky: ["#7a1f4b", "#d4607a", "#ffd9c2"], glow: "#fff0e0", hills: ["#f3b49a", "#e58a73", "#c9645a", "#9c4448"], roll: 0.6 },
    motif: "bag",
  },
  {
    id: "manufacturing",
    palette: { id: "manufacturing", sky: ["#26323f", "#5d7083", "#d6dee6"], glow: "#f4f6f8", hills: ["#a3b0bd", "#7f8e9d", "#5d6c7c", "#3e4b59", "#262f3a"], roll: 0.8 },
    motif: "gear",
  },
  {
    id: "logistics",
    palette: { id: "logistics", sky: ["#1c2f5c", "#4a71b5", "#f6c88f"], glow: "#ffe6c2", hills: ["#e8b77b", "#cf9356", "#a66f3d", "#714a2a"], roll: 0.45 },
    motif: "route",
  },
  {
    id: "hospitality",
    palette: { id: "hospitality", sky: ["#3b1e57", "#b2557a", "#ffc98a"], glow: "#ffe4b8", hills: ["#e9a47c", "#c97b63", "#9a5853", "#683a44"], roll: 0.5 },
    motif: "cloche",
  },
  {
    id: "government",
    palette: { id: "government", sky: ["#102a4c", "#365f95", "#dbe5f0"], glow: "#ffffff", hills: ["#9fb6cf", "#6f8fb2", "#4a6b92", "#2d4a6e"], roll: 0.4, clouds: true },
    motif: "columns",
  },
  {
    id: "technology",
    palette: { id: "technology", sky: ["#120d38", "#3b2f8f", "#7fd3e8"], glow: "#c9f3ff", hills: ["#5fc2d6", "#3d97c2", "#3a6aa8", "#33447f", "#21265a"], roll: 0.9 },
    motif: "circuit",
  },
  {
    id: "transport",
    palette: { id: "transport", sky: ["#14365e", "#3f7fbf", "#d4e6f5"], glow: "#ffffff", hills: ["#a6c9ad", "#78aa88", "#4f866a", "#30604b"], roll: 0.4, clouds: true },
    motif: "train",
  },
];

/**
 * Draw a motif in a `size` box centred on (cx, cy), stroked in `colour`. Line art only, so it
 * reads in one colour on any background.
 */
export function drawMotif(ctx: CanvasRenderingContext2D, motif: Motif, cx: number, cy: number, size: number, colour: string) {
  if (motif === "none") return;
  const u = size;
  const P = (x: number, y: number): [number, number] => [cx + x * u, cy + y * u];
  ctx.save();
  ctx.strokeStyle = colour;
  ctx.fillStyle = colour;
  ctx.lineWidth = Math.max(1.5, u * 0.07);
  ctx.lineCap = "round";
  ctx.lineJoin = "round";
  const path = (pts: [number, number][], close = false) => {
    ctx.beginPath();
    pts.forEach(([x, y], i) => {
      const [a, b] = P(x, y);
      if (i === 0) ctx.moveTo(a, b);
      else ctx.lineTo(a, b);
    });
    if (close) ctx.closePath();
    ctx.stroke();
  };
  const circle = (x: number, y: number, r: number, fill = false) => {
    const [a, b] = P(x, y);
    ctx.beginPath();
    ctx.arc(a, b, r * u, 0, Math.PI * 2);
    if (fill) ctx.fill();
    else ctx.stroke();
  };
  switch (motif) {
    case "pulse": // a heartbeat line through a rounded square
      ctx.beginPath();
      ctx.roundRect(cx - 0.46 * u, cy - 0.46 * u, 0.92 * u, 0.92 * u, 0.22 * u);
      ctx.stroke();
      path([[-0.36, 0.04], [-0.14, 0.04], [-0.05, -0.24], [0.06, 0.28], [0.15, 0.04], [0.36, 0.04]]);
      break;
    case "book": // an open book
      path([[0, -0.3], [-0.12, -0.38], [-0.48, -0.38], [-0.48, 0.3], [-0.12, 0.3], [0, 0.38], [0.12, 0.3], [0.48, 0.3], [0.48, -0.38], [0.12, -0.38], [0, -0.3]]);
      path([[0, -0.3], [0, 0.38]]);
      break;
    case "bars": // a rising bar chart with a trend line
      path([[-0.48, 0.42], [0.48, 0.42]]);
      for (const [x, top] of [[-0.3, 0.12], [-0.05, -0.04], [0.2, -0.2]] as [number, number][]) {
        ctx.beginPath();
        const [a, b] = P(x - 0.08, top);
        ctx.rect(a, b, 0.16 * u, (0.32 - top) * u);
        ctx.stroke();
      }
      path([[-0.42, -0.1], [-0.12, -0.26], [0.12, -0.3], [0.42, -0.46]]);
      break;
    case "bag": // a shopping bag
      path([[-0.36, -0.16], [0.36, -0.16], [0.42, 0.44], [-0.42, 0.44]], true);
      ctx.beginPath();
      ctx.arc(cx, cy - 0.16 * u, 0.18 * u, Math.PI, 0);
      ctx.stroke();
      break;
    case "gear": { // a gear: ring with eight teeth
      const teeth = 8;
      ctx.beginPath();
      for (let i = 0; i < teeth * 2; i++) {
        const a0 = (i / (teeth * 2)) * Math.PI * 2;
        const a1 = ((i + 1) / (teeth * 2)) * Math.PI * 2;
        const r = i % 2 === 0 ? 0.46 : 0.34;
        const [x0, y0] = P(Math.cos(a0) * r, Math.sin(a0) * r);
        const [x1, y1] = P(Math.cos(a1) * r, Math.sin(a1) * r);
        if (i === 0) ctx.moveTo(x0, y0);
        else ctx.lineTo(x0, y0);
        ctx.lineTo(x1, y1);
      }
      ctx.closePath();
      ctx.stroke();
      circle(0, 0, 0.14);
      break;
    }
    case "route": { // a dashed route between two places
      ctx.setLineDash([u * 0.1, u * 0.08]);
      ctx.beginPath();
      const [a, b] = P(-0.34, 0.3);
      const [c1, d1] = P(-0.1, -0.5);
      const [c2, d2] = P(0.1, 0.5);
      const [e, f] = P(0.34, -0.22);
      ctx.moveTo(a, b);
      ctx.bezierCurveTo(c1, d1, c2, d2, e, f);
      ctx.stroke();
      ctx.setLineDash([]);
      circle(-0.34, 0.3, 0.07, true);
      // A location pin at the destination.
      ctx.beginPath();
      const [px, py] = P(0.34, -0.22);
      ctx.moveTo(px, py + 0.02 * u);
      ctx.arc(px, py - 0.14 * u, 0.12 * u, Math.PI * 0.75, Math.PI * 0.25);
      ctx.closePath();
      ctx.stroke();
      break;
    }
    case "cloche": // a serving dome on a tray
      path([[-0.48, 0.28], [0.48, 0.28]]);
      ctx.beginPath();
      ctx.arc(cx, cy + 0.2 * u, 0.38 * u, Math.PI, 0);
      ctx.stroke();
      circle(0, -0.24, 0.06, true);
      break;
    case "columns": // a building with a pediment and columns
      path([[-0.48, -0.16], [0, -0.44], [0.48, -0.16]], true);
      path([[-0.44, 0.42], [0.44, 0.42]]);
      for (const x of [-0.3, -0.1, 0.1, 0.3]) path([[x, -0.08], [x, 0.32]]);
      break;
    case "train": { // the front of a train on its rails
      ctx.beginPath();
      ctx.roundRect(cx - 0.32 * u, cy - 0.46 * u, 0.64 * u, 0.74 * u, 0.16 * u);
      ctx.stroke();
      ctx.beginPath();
      ctx.roundRect(cx - 0.22 * u, cy - 0.34 * u, 0.44 * u, 0.24 * u, 0.05 * u);
      ctx.stroke();
      circle(-0.16, 0.12, 0.05, true);
      circle(0.16, 0.12, 0.05, true);
      path([[-0.2, 0.28], [-0.32, 0.46]]);
      path([[0.2, 0.28], [0.32, 0.46]]);
      path([[-0.44, 0.46], [0.44, 0.46]]);
      break;
    }
    case "circuit": // nodes joined by circuit traces
      path([[-0.42, -0.2], [-0.12, -0.2], [0.04, -0.36], [0.4, -0.36]]);
      path([[-0.42, 0.2], [0.1, 0.2], [0.26, 0.04], [0.4, 0.04]]);
      path([[-0.12, -0.2], [-0.12, 0.2]]);
      for (const [x, y] of [[-0.42, -0.2], [0.4, -0.36], [-0.42, 0.2], [0.4, 0.04], [-0.12, 0.2]] as [number, number][]) circle(x, y, 0.06, true);
      break;
  }
  ctx.restore();
}

export function hexToRgb(hex: string): [number, number, number] {
  const h = /^#?([0-9a-f]{6})$/i.exec(hex.trim())?.[1] ?? "000000";
  return [0, 2, 4].map((i) => parseInt(h.slice(i, i + 2), 16)) as [number, number, number];
}

export function rgbToHex([r, g, b]: [number, number, number]): string {
  return "#" + [r, g, b].map((v) => Math.round(Math.max(0, Math.min(255, v))).toString(16).padStart(2, "0")).join("");
}

/** `a` moved towards `b` by `t` (0..1). */
export function mix(a: string, b: string, t: number): string {
  const x = hexToRgb(a);
  const y = hexToRgb(b);
  return rgbToHex([0, 1, 2].map((i) => x[i] + (y[i] - x[i]) * t) as [number, number, number]);
}

/** A palette built from one brand colour (the console's accent colour). */
export function paletteFrom(accent: string): Palette {
  const dark = (t: number) => mix(accent, "#000000", t);
  const light = (t: number) => mix(accent, "#ffffff", t);
  return {
    id: "accent",
    sky: [dark(0.45), light(0.15), light(0.8)],
    glow: light(0.9),
    hills: [light(0.6), light(0.35), accent, dark(0.3), dark(0.55)],
  };
}

/** Deterministic random numbers (mulberry32), so a seed always draws the same hills. */
export function rng(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/** The ridge line of every hill layer, back to front: `layers` arrays of [x, y] points. */
export function hillRidges(seed: number, width: number, height: number, layers = 5, steps = 96, roll = 1): [number, number][][] {
  const r = rng(seed);
  const portrait = height > width;
  // Where the hills start and how much they roll, as parts of the height.
  const top = portrait ? 0.6 : 0.5;
  // Fewer layers spread over the same ground.
  const gap = ((portrait ? 0.07 : 0.095) * 5) / Math.max(layers, 1) * (layers < 5 ? 0.8 : 1);
  const unit = Math.min(width, height);
  const out: [number, number][][] = [];
  for (let l = 0; l < layers; l++) {
    const base = height * (top + gap * l);
    const amp = unit * (0.05 + 0.018 * l) * (roll < 1 ? 1.6 : 1);
    const waves = [0, 1, 2].map((i) => ({
      freq: (0.5 + r() * 1.1) * (i + 1) * 0.8 * roll,
      phase: r() * Math.PI * 2,
      weight: [1, 0.45, 0.18][i],
    }));
    const pts: [number, number][] = [];
    for (let s = 0; s <= steps; s++) {
      const x = (width * s) / steps;
      const u = x / width;
      let y = 0;
      for (const w of waves) y += w.weight * Math.sin(u * Math.PI * 2 * w.freq + w.phase);
      pts.push([x, base - (amp * y) / 1.63]);
    }
    out.push(pts);
  }
  return out;
}

/** The largest font size (px) at which `measure` says the text fits `maxWidth`, capped at `max`. */
export function fitFont(measure: (size: number) => number, maxWidth: number, max: number, min = 8): number {
  let size = max;
  while (size > min && measure(size) > maxWidth) size = Math.floor(size * 0.94);
  return Math.max(size, min);
}

/** Up to three initials of an organization's name, for a square logo. */
export function initials(name: string): string {
  const words = name.trim().split(/\s+/).filter((w) => /[\p{L}\p{N}]/u.test(w));
  if (words.length === 0) return "";
  if (words.length === 1) return Array.from(words[0]).slice(0, 2).join("").toUpperCase();
  return words
    .slice(0, 3)
    .map((w) => Array.from(w)[0])
    .join("")
    .toUpperCase();
}

const FONT = `"Segoe UI Variable Display", "Segoe UI", "Helvetica Neue", Arial, system-ui, sans-serif`;

export interface WallpaperOptions {
  width: number;
  height: number;
  title: string;
  subtitle?: string;
  palette: Palette;
  seed: number;
  /** A symbol above the name (industry presets). */
  motif?: Motif;
  /** The same symbol large and faint across the sky, as a background overlay. */
  overlay?: boolean;
}

/** Draw the hills wallpaper with the name in the middle. */
export function drawWallpaper(ctx: CanvasRenderingContext2D, o: WallpaperOptions) {
  const { width: w, height: h, palette: p } = o;
  const sky = ctx.createLinearGradient(0, 0, 0, h * 0.75);
  sky.addColorStop(0, p.sky[0]);
  sky.addColorStop(0.55, p.sky[1]);
  sky.addColorStop(1, p.sky[2]);
  ctx.fillStyle = sky;
  ctx.fillRect(0, 0, w, h);
  const r = rng(o.seed ^ 0x5bd1e995);
  const gx = w * (0.3 + r() * 0.4);
  const glow = ctx.createRadialGradient(gx, h * 0.6, 0, gx, h * 0.6, Math.max(w, h) * 0.55);
  const [gr, gg, gb] = hexToRgb(p.glow);
  glow.addColorStop(0, `rgba(${gr},${gg},${gb},0.6)`);
  glow.addColorStop(1, `rgba(${gr},${gg},${gb},0)`);
  ctx.fillStyle = glow;
  ctx.fillRect(0, 0, w, h);
  if (p.clouds) {
    // A few soft clouds: clusters of faded white circles, high in the sky.
    const unit = Math.min(w, h);
    const count = 3 + Math.floor(r() * 3);
    for (let c = 0; c < count; c++) {
      const cx = w * (0.08 + r() * 0.84);
      const cy = h * (0.08 + r() * 0.25);
      const size = unit * (0.06 + r() * 0.07);
      for (let k = 0; k < 7; k++) {
        const x = cx + (r() - 0.5) * size * 2.6;
        const y = cy + (r() - 0.5) * size * 0.6;
        const rad = size * (0.5 + r() * 0.6);
        const g = ctx.createRadialGradient(x, y, 0, x, y, rad);
        g.addColorStop(0, "rgba(255,255,255,0.55)");
        g.addColorStop(1, "rgba(255,255,255,0)");
        ctx.fillStyle = g;
        ctx.fillRect(x - rad, y - rad, rad * 2, rad * 2);
      }
    }
  }
  // A large, faint industry icon in the sky; the hills are drawn over its lower part.
  if (o.overlay && o.motif && o.motif !== "none") {
    const unit = Math.min(w, h);
    const portrait = h > w;
    drawMotif(ctx, o.motif, portrait ? w / 2 : w * 0.8, portrait ? h * 0.17 : h * 0.4, unit * (portrait ? 0.6 : 0.5), "rgba(255,255,255,0.17)");
  }
  const ridges = hillRidges(o.seed, w, h, p.hills.length, 96, p.roll ?? 1);
  ridges.forEach((pts, i) => {
    const colour = p.hills[i];
    const minY = Math.min(...pts.map(([, y]) => y));
    const g = ctx.createLinearGradient(0, minY, 0, h);
    g.addColorStop(0, colour);
    g.addColorStop(1, mix(colour, "#000000", 0.25));
    ctx.fillStyle = g;
    ctx.beginPath();
    ctx.moveTo(0, h);
    ctx.lineTo(pts[0][0], pts[0][1]);
    for (let k = 1; k < pts.length - 1; k++) {
      const [x0, y0] = pts[k];
      const [x1, y1] = pts[k + 1];
      ctx.quadraticCurveTo(x0, y0, (x0 + x1) / 2, (y0 + y1) / 2);
    }
    const last = pts[pts.length - 1];
    ctx.lineTo(last[0], last[1]);
    ctx.lineTo(w, h);
    ctx.closePath();
    ctx.fill();
    // A thin light rim along the ridge, as if lit from behind.
    ctx.strokeStyle = "rgba(255,255,255,0.12)";
    ctx.lineWidth = Math.max(1, Math.min(w, h) * 0.002);
    ctx.stroke();
  });
  // The name in the middle, white with a soft shadow.
  const title = o.title.trim();
  if (title) {
    const unit = Math.min(w, h);
    const size = fitFont(
      (s) => {
        ctx.font = `600 ${s}px ${FONT}`;
        return ctx.measureText(title).width;
      },
      w * 0.8,
      Math.round(unit * 0.12),
    );
    const cy = h * (h > w ? 0.38 : 0.42);
    ctx.save();
    ctx.textAlign = "center";
    ctx.textBaseline = "middle";
    ctx.shadowColor = "rgba(0,0,0,0.28)";
    ctx.shadowBlur = unit * 0.02;
    ctx.shadowOffsetY = unit * 0.004;
    ctx.fillStyle = "#ffffff";
    ctx.font = `600 ${size}px ${FONT}`;
    ctx.fillText(title, w / 2, cy);
    if (o.motif && o.motif !== "none") drawMotif(ctx, o.motif, w / 2, cy - size * 1.45, size * 1.15, "rgba(255,255,255,0.92)");
    const sub = o.subtitle?.trim();
    if (sub) {
      const subSize = fitFont(
        (s) => {
          ctx.font = `400 ${s}px ${FONT}`;
          return ctx.measureText(sub).width;
        },
        w * 0.7,
        Math.round(size * 0.32),
      );
      ctx.font = `400 ${subSize}px ${FONT}`;
      ctx.fillStyle = "rgba(255,255,255,0.88)";
      ctx.fillText(sub, w / 2, cy + size * 0.62 + subSize * 0.6);
    }
    ctx.restore();
  }
}

export interface LogoOptions {
  width: number;
  height: number;
  title: string;
  /** Text colour; a square logo puts white initials on a tile of this colour instead. */
  colour: string;
  /** Fill the background (BMP has no transparency); `undefined` keeps it transparent. */
  background?: string;
  /** A symbol: in the tile of a square logo instead of initials, left of the name otherwise. */
  motif?: Motif;
}

/** Draw a text logo: the name across a wide logo, initials on a rounded tile for a square one. */
export function drawLogo(ctx: CanvasRenderingContext2D, o: LogoOptions) {
  const { width: w, height: h } = o;
  ctx.clearRect(0, 0, w, h);
  if (o.background) {
    ctx.fillStyle = o.background;
    ctx.fillRect(0, 0, w, h);
  }
  ctx.textAlign = "center";
  ctx.textBaseline = "middle";
  const square = Math.abs(w - h) < Math.min(w, h) * 0.2;
  if (square) {
    const pad = Math.min(w, h) * 0.06;
    const r = Math.min(w, h) * 0.18;
    ctx.fillStyle = o.colour;
    ctx.beginPath();
    ctx.roundRect(pad, pad, w - pad * 2, h - pad * 2, r);
    ctx.fill();
    if (o.motif && o.motif !== "none") {
      drawMotif(ctx, o.motif, w / 2, h / 2, Math.min(w, h) * 0.56, "#ffffff");
      return;
    }
    const text = initials(o.title);
    const size = fitFont(
      (s) => {
        ctx.font = `700 ${s}px ${FONT}`;
        return ctx.measureText(text).width;
      },
      w * 0.7,
      Math.round(h * 0.46),
    );
    ctx.font = `700 ${size}px ${FONT}`;
    ctx.fillStyle = "#ffffff";
    ctx.fillText(text, w / 2, h / 2 + size * 0.04);
    return;
  }
  const text = o.title.trim();
  const mark = o.motif && o.motif !== "none";
  // With a symbol, the name moves right to make room for it on its left.
  const markSize = h * 0.62;
  const room = mark ? markSize * 1.25 : 0;
  const size = fitFont(
    (s) => {
      ctx.font = `600 ${s}px ${FONT}`;
      return ctx.measureText(text).width;
    },
    w * 0.92 - room,
    Math.round(h * 0.6),
  );
  ctx.font = `600 ${size}px ${FONT}`;
  ctx.fillStyle = o.colour;
  if (!mark) {
    ctx.fillText(text, w / 2, h / 2);
    return;
  }
  const textW = ctx.measureText(text).width;
  const left = (w - (room + textW)) / 2;
  drawMotif(ctx, o.motif!, left + markSize / 2, h / 2, markSize, o.colour);
  ctx.textAlign = "left";
  ctx.fillText(text, left + room, h / 2);
}

/**
 * A 24-bit Windows bitmap of RGBA pixels (alpha blended over white), bottom-up as BMP stores it.
 * Windows' OEM logo must be a BMP.
 */
export function encodeBmp(width: number, height: number, rgba: Uint8ClampedArray | Uint8Array): Uint8Array<ArrayBuffer> {
  const row = Math.ceil((width * 3) / 4) * 4;
  const size = 54 + row * height;
  const out = new Uint8Array(size);
  const v = new DataView(out.buffer);
  out[0] = 0x42;
  out[1] = 0x4d;
  v.setUint32(2, size, true);
  v.setUint32(10, 54, true);
  v.setUint32(14, 40, true);
  v.setInt32(18, width, true);
  v.setInt32(22, height, true);
  v.setUint16(26, 1, true);
  v.setUint16(28, 24, true);
  v.setUint32(34, row * height, true);
  v.setInt32(38, 2835, true);
  v.setInt32(42, 2835, true);
  for (let y = 0; y < height; y++) {
    const dst = 54 + (height - 1 - y) * row;
    for (let x = 0; x < width; x++) {
      const s = (y * width + x) * 4;
      const a = rgba[s + 3] / 255;
      const over = (c: number) => Math.round(c * a + 255 * (1 - a));
      out[dst + x * 3] = over(rgba[s + 2]);
      out[dst + x * 3 + 1] = over(rgba[s + 1]);
      out[dst + x * 3 + 2] = over(rgba[s]);
    }
  }
  return out;
}

/** Image format from the first bytes (as the agents check them). */
export function sniff(b: Uint8Array): "png" | "jpeg" | "bmp" | null {
  if (b.length >= 8 && b[0] === 0x89 && b[1] === 0x50 && b[2] === 0x4e && b[3] === 0x47) return "png";
  if (b.length >= 3 && b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) return "jpeg";
  if (b.length > 54 && b[0] === 0x42 && b[1] === 0x4d) return "bmp";
  return null;
}

/** The size to draw an image of `w`×`h` into `bw`×`bh` keeping its proportions (contain). */
export function contain(w: number, h: number, bw: number, bh: number): { width: number; height: number } {
  const s = Math.min(bw / w, bh / h);
  return { width: Math.max(1, Math.round(w * s)), height: Math.max(1, Math.round(h * s)) };
}
