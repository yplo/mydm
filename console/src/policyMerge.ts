// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Compare two sets of settings (policy versions or policy templates) and merge them, one choice per
// setting (PLAN.md, "Compare and merge policies"). Pure functions: the page is policyCompare.tsx.

import type { Setting } from "./api";

/** Where a setting stands between the two sides. */
export type DiffStatus = "same" | "different" | "left_only" | "right_only";

/** What goes into the merged result for one setting. `strict`: value by value (policyStrict.ts). */
export type Choice = "left" | "right" | "strict" | "omit";

/** One field (a leaf of the setting's value, or its platforms) and its value on each side. */
export interface FieldDiff {
  path: string;
  left?: string;
  right?: string;
  same: boolean;
}

export interface DiffRow {
  /** type + id (+ occurrence, should a list hold the same setting twice). */
  key: string;
  type: string;
  id: string;
  left?: Setting;
  right?: Setting;
  status: DiffStatus;
  /** Every field of both sides; `same` tells which differ. */
  fields: FieldDiff[];
}

export const settingId = (s: Setting) => s.id || "default";

/** Keys a list of settings by type and id. A repeated pair (the server refuses one, but a template
 * file could hold it) gets a counter so nothing is lost. */
function keyed(list: Setting[]): Map<string, Setting> {
  const out = new Map<string, Setting>();
  for (const s of list) {
    const base = `${s.type}#${settingId(s)}`;
    let key = base;
    for (let n = 2; out.has(key); n++) key = `${base}#${n}`;
    out.set(key, s);
  }
  return out;
}

/** Canonical JSON (sorted keys), so key order never counts as a difference. */
export function canonical(v: unknown): string {
  if (Array.isArray(v)) return `[${v.map(canonical).join(",")}]`;
  if (v && typeof v === "object") {
    const o = v as Record<string, unknown>;
    return `{${Object.keys(o)
      .filter((k) => o[k] !== undefined)
      .sort()
      .map((k) => `${JSON.stringify(k)}:${canonical(o[k])}`)
      .join(",")}}`;
  }
  return JSON.stringify(v ?? null);
}

/** A scalar as text: strings as written, the rest as JSON. */
export function scalar(v: unknown): string {
  return typeof v === "string" ? v : JSON.stringify(v);
}

/**
 * Flattens a value into leaf paths: `a.b`, `list[0].name`. Arrays of scalars stay one field (shown
 * joined with ", "), so a reordered or extended list reads as one change. Empty objects and arrays
 * are leaves too, so they still show.
 */
export function flatten(v: unknown, prefix = "", out: Map<string, string> = new Map()): Map<string, string> {
  if (Array.isArray(v)) {
    if (v.length === 0 || v.every((x) => x === null || typeof x !== "object")) out.set(prefix, v.map(scalar).join(", "));
    else v.forEach((x, i) => flatten(x, `${prefix}[${i}]`, out));
  } else if (v && typeof v === "object") {
    const keys = Object.keys(v as object).filter((k) => (v as Record<string, unknown>)[k] !== undefined);
    if (keys.length === 0) out.set(prefix, "{}");
    for (const k of keys) flatten((v as Record<string, unknown>)[k], prefix ? `${prefix}.${k}` : k, out);
  } else if (v !== undefined) {
    out.set(prefix, scalar(v));
  }
  return out;
}

/** The fields of a setting that a merge cares about: its value, platforms and scope. */
function settingFields(s?: Setting): Map<string, string> {
  if (!s) return new Map();
  const out = flatten(s.value, "value");
  if (s.platforms?.length) out.set("platforms", [...s.platforms].sort().join(", "));
  if (s.scope) out.set("scope", s.scope);
  return out;
}

/** Same setting? Value, platforms and scope compared without regard to key order. */
export function sameSetting(a: Setting, b: Setting): boolean {
  const plat = (s: Setting) => [...(s.platforms ?? [])].sort();
  return canonical(a.value) === canonical(b.value) && canonical(plat(a)) === canonical(plat(b)) && (a.scope ?? "") === (b.scope ?? "");
}

/** One row: a setting as each side has it. */
export function settingRow(key: string, a?: Setting, b?: Setting): DiffRow {
  const s = (a ?? b)!;
  const status: DiffStatus = !b ? "left_only" : !a ? "right_only" : sameSetting(a, b) ? "same" : "different";
  const fa = settingFields(a);
  const fb = settingFields(b);
  const paths = [...fa.keys(), ...[...fb.keys()].filter((p) => !fa.has(p))];
  const fields = paths.map((path) => ({ path, left: fa.get(path), right: fb.get(path), same: fa.get(path) === fb.get(path) }));
  return { key, type: s.type, id: settingId(s), left: a, right: b, status, fields };
}

/** Compares two lists of settings. Rows come in the left side's order, then what only the right has. */
export function diffSettings(left: Setting[], right: Setting[]): DiffRow[] {
  const l = keyed(left);
  const r = keyed(right);
  const keys = [...l.keys(), ...[...r.keys()].filter((k) => !l.has(k))];
  return keys.map((key) => settingRow(key, l.get(key), r.get(key)));
}

/** Ready-made ways to fill in every choice at once. */
export type Preset = "strict" | "union_left" | "union_right" | "left" | "right" | "common";

/** The choice a preset makes for one row. */
export function presetChoice(row: DiffRow, preset: Preset): Choice {
  switch (preset) {
    case "strict":
      return row.status === "different" ? "strict" : row.left ? "left" : "right";
    case "union_left":
      return row.left ? "left" : "right";
    case "union_right":
      return row.right ? "right" : "left";
    case "left":
      return row.left ? "left" : "omit";
    case "right":
      return row.right ? "right" : "omit";
    case "common":
      return row.status === "same" ? "left" : "omit";
  }
}

/** Default choices: everything from both sides, the left side winning where they differ. */
export function defaultChoices(rows: DiffRow[], preset: Preset = "union_left"): Record<string, Choice> {
  return Object.fromEntries(rows.map((r) => [r.key, presetChoice(r, preset)]));
}

/** A choice that can't be honoured (the chosen side has no such setting) counts as omit. */
export function effectiveChoice(row: DiffRow, choice: Choice | undefined): Choice {
  if (choice === "left" && row.left) return "left";
  if (choice === "right" && row.right) return "right";
  if (choice === "strict" && row.left && row.right) return "strict";
  return "omit";
}

/** The merged settings, in row order. `strict` gives a row's value-by-value result. */
export function mergeSettings(rows: DiffRow[], choices: Record<string, Choice>, strict?: (row: DiffRow) => Setting): Setting[] {
  const out: Setting[] = [];
  for (const row of rows) {
    const c = effectiveChoice(row, choices[row.key]);
    if (c === "strict") out.push(strict ? strict(row) : structuredClone(row.left!));
    else if (c !== "omit") out.push(structuredClone(c === "left" ? row.left! : row.right!));
  }
  return out;
}

/** Counts of each status, for the summary at the top of the page. */
export function summarize(rows: DiffRow[]): Record<DiffStatus, number> {
  const out: Record<DiffStatus, number> = { same: 0, different: 0, left_only: 0, right_only: 0 };
  for (const r of rows) out[r.status]++;
  return out;
}

/** A side of the comparison as written in the address: `p.<policy id>.<version>` or `t.<template id>`. */
export interface SourceRef {
  kind: "policy" | "template";
  id: string;
  version?: number;
}

export function parseRef(s: string | undefined): SourceRef | null {
  if (!s) return null;
  const m = s.match(/^(p|t)\.([A-Za-z0-9_-]+)(?:\.(\d+))?$/);
  if (!m) return null;
  return m[1] === "p" ? { kind: "policy", id: m[2], version: m[3] ? Number(m[3]) : undefined } : { kind: "template", id: m[2] };
}

export function formatRef(r: SourceRef | null): string {
  if (!r) return "-";
  return r.kind === "template" ? `t.${r.id}` : `p.${r.id}${r.version ? `.${r.version}` : ""}`;
}
