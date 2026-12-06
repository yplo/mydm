// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The image fields of the branding settings (`x-editor: "image"` in desktop.branding@1 and
// android.branding@1; PLAN.md, "Branding images"): pick a file, or create a corporate image here
// (rolling hills with the organization's name, or a text logo). Either way the image is uploaded
// to POST /api/v1/content/images and the field holds {sha256, size, name}. Formats the device
// needs (a BMP for Windows' "About" logo) are made in the browser.

import { useEffect, useMemo, useRef, useState } from "react";
import { ImagePlus, RefreshCw, Sparkles, Trash2, Upload } from "lucide-react";
import { api, fetchBlob, type JsonSchema } from "./api";
import { contain, drawLogo, drawWallpaper, encodeBmp, INDUSTRIES, PALETTES, paletteFrom, sniff, type Industry, type Palette } from "./brandImage";
import { useBranding } from "./branding";
import { t } from "./i18n";

type Json = null | boolean | number | string | Json[] | { [k: string]: Json };

interface ImageSpec {
  kind: "wallpaper" | "logo";
  width: number;
  height: number;
  formats: ("png" | "jpeg" | "bmp")[];
}

function spec(schema: JsonSchema): ImageSpec {
  const x = (schema["x-image"] ?? {}) as Partial<ImageSpec>;
  return {
    kind: x.kind === "logo" ? "logo" : "wallpaper",
    width: x.width ?? 1920,
    height: x.height ?? 1080,
    formats: x.formats?.length ? x.formats : ["png", "jpeg"],
  };
}

const LARGEST = 7680;

function canvas(width: number, height: number): [HTMLCanvasElement, CanvasRenderingContext2D] {
  const c = document.createElement("canvas");
  c.width = width;
  c.height = height;
  const ctx = c.getContext("2d");
  if (!ctx) throw new Error(t("This browser can't draw images."));
  return [c, ctx];
}

/** The canvas as a file in the first format the setting accepts (JPEG for photos, PNG for logos). */
async function encode(c: HTMLCanvasElement, s: ImageSpec, base: string): Promise<File> {
  const ctx = c.getContext("2d")!;
  if (s.formats.length === 1 && s.formats[0] === "bmp") {
    const data = ctx.getImageData(0, 0, c.width, c.height).data;
    return new File([encodeBmp(c.width, c.height, data)], `${base}.bmp`, { type: "image/bmp" });
  }
  const jpeg = s.kind === "wallpaper" && s.formats.includes("jpeg");
  const type = jpeg ? "image/jpeg" : "image/png";
  const blob = await new Promise<Blob | null>((ok) => c.toBlob(ok, type, 0.92));
  if (!blob) throw new Error(t("This browser can't draw images."));
  return new File([blob], `${base}.${jpeg ? "jpg" : "png"}`, { type });
}

/** An upload as the setting needs it: kept as it is when its format fits, redrawn otherwise. */
async function prepare(file: File, s: ImageSpec): Promise<File> {
  const head = new Uint8Array(await file.slice(0, 64).arrayBuffer());
  const fmt = sniff(head);
  const bmp = await createImageBitmap(file).catch(() => null);
  if (!bmp) throw new Error(t("That file is not an image this browser can read."));
  const tooBig = Math.max(bmp.width, bmp.height) > LARGEST;
  if (fmt && s.formats.includes(fmt) && !tooBig && !(s.formats.length === 1 && s.formats[0] === "bmp" && (bmp.width !== s.width || bmp.height !== s.height))) {
    bmp.close();
    return file;
  }
  // A logo goes into the box the setting asks for; a picture keeps its size up to the cap.
  const box =
    s.kind === "logo"
      ? { width: s.width, height: s.height }
      : contain(bmp.width, bmp.height, Math.min(bmp.width, LARGEST), Math.min(bmp.height, LARGEST));
  const fit = contain(bmp.width, bmp.height, box.width, box.height);
  const [c, ctx] = canvas(box.width, box.height);
  if (s.formats.length === 1 && s.formats[0] === "bmp") {
    ctx.fillStyle = "#ffffff";
    ctx.fillRect(0, 0, box.width, box.height);
  }
  ctx.drawImage(bmp, (box.width - fit.width) / 2, (box.height - fit.height) / 2, fit.width, fit.height);
  bmp.close();
  return encode(c, s, file.name.replace(/\.[^.]*$/, "") || "image");
}

function Preview({ sha }: { sha?: string }) {
  const [url, setUrl] = useState<string>();
  useEffect(() => {
    if (!sha) return;
    let gone = false;
    let made: string | undefined;
    fetchBlob(`/content/images/${sha}`)
      .then((b) => {
        if (gone) return;
        made = URL.createObjectURL(b);
        setUrl(made);
      })
      .catch(() => setUrl(undefined));
    return () => {
      gone = true;
      if (made) URL.revokeObjectURL(made);
    };
  }, [sha]);
  if (!sha) return <div className="image-preview empty-preview"><ImagePlus size={28} /></div>;
  return <div className="image-preview">{url ? <img src={url} alt={t("Selected image")} /> : <span className="muted">{t("Loading…")}</span>}</div>;
}

/** Industry names in the reader's language. */
function industryName(id: string): string {
  const names: Record<string, string> = {
    general: t("General"),
    healthcare: t("Healthcare"),
    education: t("Education"),
    finance: t("Finance"),
    retail: t("Retail"),
    manufacturing: t("Manufacturing"),
    logistics: t("Logistics"),
    hospitality: t("Hospitality"),
    government: t("Government"),
    technology: t("Technology"),
    transport: t("Transport"),
  };
  return names[id] ?? id;
}

/** Letters for a logo preview before a name is typed. */
const SAMPLE = "Aa"; // i18n-ignore

/** One industry as a small live preview: the wallpaper or the logo it would start from. */
function IndustryTile({ industry, s, title, selected, onPick }: { industry: Industry; s: ImageSpec; title: string; selected: boolean; onPick: () => void }) {
  const ref = useRef<HTMLCanvasElement>(null);
  useEffect(() => {
    const c = ref.current;
    const ctx = c?.getContext("2d");
    if (!c || !ctx) return;
    const scale = Math.min(112 / s.width, 64 / s.height);
    c.width = Math.max(1, Math.round(s.width * scale));
    c.height = Math.max(1, Math.round(s.height * scale));
    if (s.kind === "wallpaper") drawWallpaper(ctx, { width: c.width, height: c.height, title, palette: industry.palette, seed: 7, motif: industry.motif, overlay: true });
    else drawLogo(ctx, { width: c.width, height: c.height, title: title || SAMPLE, colour: logoColour(industry), motif: industry.motif, background: "#ffffff" });
  }, [industry, s, title]);
  return (
    <button type="button" className={"industry-tile" + (selected ? " selected" : "")} aria-pressed={selected} onClick={onPick}>
      <canvas ref={ref} />
      <span>{industryName(industry.id)}</span>
    </button>
  );
}

/** A logo colour that suits the industry: the deepest colour of its sky. */
function logoColour(industry: Industry): string {
  return industry.id === "general" ? "#1d5fc4" : industry.palette.sky[0];
}

function Generator({ s, onDone }: { s: ImageSpec; onDone: (f: File) => Promise<void> }) {
  const branding = useBranding();
  const accent = branding["branding.accent_color"];
  // The green hills first; the brand colour right after it when the console has one.
  const palettes = useMemo(() => (accent && /^#[0-9a-f]{6}$/i.test(accent) ? [PALETTES[0], paletteFrom(accent), ...PALETTES.slice(1)] : PALETTES), [accent]);
  const [title, setTitle] = useState(branding["branding.organization"] || "");
  const [subtitle, setSubtitle] = useState("");
  const [paletteId, setPaletteId] = useState(palettes[0].id);
  const [seed, setSeed] = useState(() => Math.floor(Math.random() * 1e9));
  const [colour, setColour] = useState(accent && /^#[0-9a-f]{6}$/i.test(accent) ? accent : "#ffffff");
  const [industryId, setIndustryId] = useState("general");
  const [showMotif, setShowMotif] = useState(true);
  const [overlay, setOverlay] = useState(true);
  const industry = INDUSTRIES.find((i) => i.id === industryId) ?? INDUSTRIES[0];
  const motif = showMotif ? industry.motif : "none";
  // Every palette on offer: the general ones and each industry's.
  const allPalettes = useMemo(() => {
    const seen = new Set<string>();
    return [...palettes, ...INDUSTRIES.map((i) => i.palette)].filter((p) => !seen.has(p.id) && seen.add(p.id));
  }, [palettes]);
  const pickIndustry = (i: Industry) => {
    setIndustryId(i.id);
    setPaletteId(i.palette.id);
    if (s.kind === "logo") setColour(logoColour(i));
  };
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string>();
  const ref = useRef<HTMLCanvasElement>(null);
  const palette: Palette = allPalettes.find((p) => p.id === paletteId) ?? palettes[0];
  const bmpOnly = s.formats.length === 1 && s.formats[0] === "bmp";

  const draw = (ctx: CanvasRenderingContext2D, w: number, h: number, scale: number) => {
    if (s.kind === "wallpaper") drawWallpaper(ctx, { width: w, height: h, title, subtitle, palette, seed, motif, overlay });
    else drawLogo(ctx, { width: w, height: h, title, colour, motif, background: bmpOnly ? "#ffffff" : undefined });
    void scale;
  };

  useEffect(() => {
    const c = ref.current;
    const ctx = c?.getContext("2d");
    if (!c || !ctx) return;
    // The preview is the same drawing at a smaller size.
    const scale = Math.min(1, 480 / s.width, 270 / s.height);
    c.width = Math.round(s.width * scale);
    c.height = Math.round(s.height * scale);
    draw(ctx, c.width, c.height, scale);
  });

  const use = async () => {
    setBusy(true);
    setErr(undefined);
    try {
      const [c, ctx] = canvas(s.width, s.height);
      draw(ctx, s.width, s.height, 1);
      const base = (title || "branding").replace(/[^\p{L}\p{N}]+/gu, "-").replace(/^-|-$/g, "").toLowerCase() || "branding";
      await onDone(await encode(c, s, `${base}-${s.kind}`));
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const names: Record<string, string> = {
    hills: t("Green hills"),
    accent: t("Brand color"),
    dawn: t("Dawn"),
    meadow: t("Meadow"),
    dusk: t("Dusk"),
    slate: t("Slate"),
  };
  return (
    <div className="image-generator">
      <div className="industry-picker" role="group" aria-label={t("Start from an industry")}>
        <span className="label">{t("Start from an industry")}</span>
        <div className="industry-tiles">
          {INDUSTRIES.map((i) => (
            <IndustryTile key={i.id} industry={i} s={s} title={title} selected={i.id === industryId} onPick={() => pickIndustry(i)} />
          ))}
        </div>
      </div>
      <canvas ref={ref} className={s.kind === "logo" ? "logo-canvas" : undefined} />
      <div className="image-generator-form">
        <label className="field">
          <span className="label">{t("Organization name")}</span>
          <input aria-label={t("Organization name")} value={title} onChange={(e) => setTitle(e.target.value)} maxLength={60} />
        </label>
        {s.kind === "wallpaper" ? (
          <>
            <label className="field">
              <span className="label">{t("Second line (optional)")}</span>
              <input value={subtitle} onChange={(e) => setSubtitle(e.target.value)} maxLength={80} />
            </label>
            <label className="field">
              <span className="label">{t("Colors")}</span>
              <select value={paletteId} onChange={(e) => setPaletteId(e.target.value)}>
                {allPalettes.map((p) => (
                  <option key={p.id} value={p.id}>
                    {names[p.id] ?? industryName(p.id)}
                  </option>
                ))}
              </select>
            </label>
            <button type="button" onClick={() => setSeed(Math.floor(Math.random() * 1e9))}>
              <RefreshCw size={14} /> {t("Other hills")}
            </button>
          </>
        ) : (
          <label className="field">
            <span className="label">{t("Logo color")}</span>
            <input type="color" value={colour} onChange={(e) => setColour(e.target.value)} />
          </label>
        )}
        {industry.motif !== "none" && (
          <label className="check">
            <input type="checkbox" checked={showMotif} onChange={(e) => setShowMotif(e.target.checked)} /> {t("Show the industry symbol")}
          </label>
        )}
        {industry.motif !== "none" && showMotif && s.kind === "wallpaper" && (
          <label className="check">
            <input type="checkbox" checked={overlay} onChange={(e) => setOverlay(e.target.checked)} /> {t("Large industry icon in the background")}
          </label>
        )}
        <p className="hint">{t("{w} × {h} pixels", { w: String(s.width), h: String(s.height) })}</p>
        <button type="button" className="primary" disabled={busy || !title.trim()} onClick={use}>
          <Sparkles size={14} /> {busy ? t("Uploading…") : t("Use this image")}
        </button>
        {err && <p className="error">{err}</p>}
      </div>
    </div>
  );
}

export function ImageField({ name, schema, value, onChange, required }: { name: string; schema: JsonSchema; value: Json | undefined; onChange: (v: Json | undefined) => void; required?: boolean }) {
  const s = spec(schema);
  const v = (value && typeof value === "object" && !Array.isArray(value) ? value : {}) as { sha256?: string; size?: number; name?: string };
  const [making, setMaking] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string>();
  const file = useRef<HTMLInputElement>(null);

  const store = async (f: File) => {
    const blob = await api.upload<{ sha256: string; size: number }>("/content/images", f);
    onChange({ sha256: blob.sha256, size: blob.size, name: f.name.slice(0, 100) });
    setMaking(false);
  };
  const pick = async (f: File | undefined) => {
    if (!f) return;
    setBusy(true);
    setErr(undefined);
    try {
      await store(await prepare(f, s));
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusy(false);
      if (file.current) file.current.value = "";
    }
  };
  const accept = s.formats.length === 1 && s.formats[0] === "bmp" ? "image/*" : s.formats.map((f) => `image/${f}`).join(",");
  return (
    <fieldset className="image-field">
      <legend>
        {schema.title ?? name}
        {required ? " *" : ""}
      </legend>
      {schema.description && <p className="hint">{schema.description}</p>}
      <div className="image-field-row">
        <Preview sha={v.sha256} />
        <div className="image-field-actions">
          {v.sha256 && (
            <p className="small-text">
              {v.name ?? t("Image")} · <span className="mono">{v.sha256.slice(0, 12)}</span>
              {v.size ? ` · ${Math.max(1, Math.round(v.size / 1024))} KB` : ""}
            </p>
          )}
          <div className="row">
            <button type="button" disabled={busy} onClick={() => file.current?.click()}>
              <Upload size={14} /> {busy ? t("Uploading…") : t("Upload image")}
            </button>
            <button type="button" onClick={() => setMaking(!making)}>
              <Sparkles size={14} /> {s.kind === "logo" ? t("Make a text logo") : t("Create a branded image")}
            </button>
            {v.sha256 && (
              <button type="button" onClick={() => onChange(undefined)}>
                <Trash2 size={14} /> {t("Remove")}
              </button>
            )}
          </div>
          <input ref={file} type="file" accept={accept} hidden onChange={(e) => pick(e.target.files?.[0])} />
          {err && <p className="error">{err}</p>}
        </div>
      </div>
      {making && <Generator s={s} onDone={store} />}
    </fieldset>
  );
}
