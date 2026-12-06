// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import { contain, drawLogo, drawMotif, drawWallpaper, encodeBmp, INDUSTRIES, fitFont, hexToRgb, hillRidges, initials, mix, paletteFrom, PALETTES, rng, sniff } from "./brandImage";

describe("branding images", () => {
  it("draws the same hills for the same seed, inside the picture", () => {
    const a = hillRidges(42, 3840, 2160);
    expect(hillRidges(42, 3840, 2160)).toEqual(a);
    expect(hillRidges(43, 3840, 2160)).not.toEqual(a);
    expect(a).toHaveLength(5);
    for (const ridge of a) {
      expect(ridge[0][0]).toBe(0);
      expect(ridge[ridge.length - 1][0]).toBe(3840);
      for (const [, y] of ridge) {
        expect(y).toBeGreaterThan(2160 * 0.3);
        expect(y).toBeLessThan(2160);
      }
    }
    // Front layers sit lower than back ones on average.
    const avg = (r: [number, number][]) => r.reduce((s, [, y]) => s + y, 0) / r.length;
    expect(avg(a[4])).toBeGreaterThan(avg(a[0]));
    // Gentle hills stay in the picture too.
    for (const ridge of hillRidges(5, 3840, 2160, 3, 96, 0.45)) for (const [, y] of ridge) expect(y).toBeGreaterThan(2160 * 0.3);
    // A phone's portrait picture keeps the hills in its lower part.
    for (const [, y] of hillRidges(7, 1440, 3120)[0]) expect(y).toBeGreaterThan(3120 * 0.5);
  });

  it("random numbers are stable and in range", () => {
    const r = rng(1);
    const xs = Array.from({ length: 100 }, r);
    expect(xs.every((x) => x >= 0 && x < 1)).toBe(true);
    expect(rng(1)()).toBe(xs[0]);
  });

  it("palettes and colours", () => {
    expect(hexToRgb("#10233f")).toEqual([16, 35, 63]);
    expect(mix("#000000", "#ffffff", 0.5)).toBe("#808080");
    const p = paletteFrom("#2f5bd3");
    expect(p.hills).toHaveLength(5);
    expect(p.hills[2]).toBe("#2f5bd3");
    for (const pal of PALETTES) expect(pal.hills.length).toBeGreaterThanOrEqual(3);
    expect(PALETTES[0].id).toBe("hills");
  });

  it("fits text and makes initials", () => {
    expect(fitFont((s) => s * 10, 500, 100)).toBeLessThanOrEqual(50);
    expect(fitFont((s) => s, 500, 100)).toBe(100);
    expect(initials("Example Holdings Pte Ltd")).toBe("EHP");
    expect(initials("Contoso")).toBe("CO");
    expect(initials("  ")).toBe("");
  });

  it("writes a 24-bit BMP Windows can read", () => {
    // 2 × 2: red, green / blue, transparent (white once blended).
    const px = new Uint8Array([255, 0, 0, 255, 0, 255, 0, 255, 0, 0, 255, 255, 0, 0, 0, 0]);
    const b = encodeBmp(2, 2, px);
    expect(sniff(b)).toBe("bmp");
    const v = new DataView(b.buffer);
    expect(v.getUint32(2, true)).toBe(b.length);
    expect(v.getInt32(18, true)).toBe(2);
    expect(v.getUint16(28, true)).toBe(24);
    // Rows are padded to 4 bytes and stored bottom-up: first the blue/transparent row.
    expect(b.length).toBe(54 + 8 * 2);
    expect(Array.from(b.slice(54, 60))).toEqual([255, 0, 0, 255, 255, 255]);
    expect(Array.from(b.slice(62, 68))).toEqual([0, 0, 255, 0, 255, 0]);
  });

  it("recognises formats and keeps proportions", () => {
    expect(sniff(new Uint8Array([0x89, 0x50, 0x4e, 0x47, 13, 10, 26, 10]))).toBe("png");
    expect(sniff(new Uint8Array([0xff, 0xd8, 0xff, 0xe0]))).toBe("jpeg");
    expect(sniff(new TextEncoder().encode("<svg></svg>"))).toBeNull();
    expect(contain(4000, 1000, 800, 300)).toEqual({ width: 800, height: 200 });
    expect(contain(100, 100, 120, 120)).toEqual({ width: 120, height: 120 });
  });

  it("industry presets are complete and draw without errors", () => {
    const ids = INDUSTRIES.map((i) => i.id);
    expect(new Set(ids).size).toBe(ids.length);
    expect(ids[0]).toBe("general");
    for (const i of ["healthcare", "education", "finance", "retail", "manufacturing", "logistics", "hospitality", "government", "technology", "transport"]) expect(ids).toContain(i);
    // A stand-in canvas that accepts every call, counting the strokes and fills.
    let marks = 0;
    const gradient = { addColorStop: () => {} };
    const ctx = new Proxy({} as Record<string, unknown>, {
      get: (_t, k) => {
        if (k === "measureText") return (txt: string) => ({ width: txt.length * 10 });
        if (k === "createLinearGradient" || k === "createRadialGradient") return () => gradient;
        if (k === "stroke" || k === "fill" || k === "fillText") return () => void marks++;
        return () => {};
      },
      set: () => true,
    }) as unknown as CanvasRenderingContext2D;
    for (const i of INDUSTRIES) {
      expect(i.palette.hills.length).toBeGreaterThanOrEqual(3);
      const before = marks;
      drawMotif(ctx, i.motif, 50, 50, 40, "#fff");
      if (i.motif !== "none") expect(marks).toBeGreaterThan(before);
      drawWallpaper(ctx, { width: 384, height: 216, title: "Example Ltd", palette: i.palette, seed: 3, motif: i.motif, overlay: true });
      drawWallpaper(ctx, { width: 144, height: 312, title: "Example Ltd", palette: i.palette, seed: 3, motif: i.motif, overlay: true });
      drawLogo(ctx, { width: 800, height: 300, title: "Example Ltd", colour: "#123456", motif: i.motif });
      drawLogo(ctx, { width: 120, height: 120, title: "Example Ltd", colour: "#123456", motif: i.motif });
    }
  });
});
