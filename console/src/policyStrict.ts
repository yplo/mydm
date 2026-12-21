// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// "Stricter wins": merges two sets of settings value by value (docs/design/policy-model.md "Stricter
// wins"). The setting schemas say which value is stricter (`x-stricter`); registry values and kernel
// parameters, whose meaning no schema knows, are decided by the compliance rules of both sides. Where
// neither value is clearly stricter nothing is guessed: the field is marked `ask`, the left value is used
// until the person picks. Pure functions: the page is policyCompare.tsx.

import type { JsonSchema, Setting, Stricter } from "./api";
import { canonical, type DiffRow, flatten, sameSetting, scalar, settingId, settingRow } from "./policyMerge";
import { type SchemaLookup, settingPlatforms } from "./settingPlatforms";

/** Where a merged value came from: one side, both put together, or neither is clearly stricter. */
export type Source = "same" | "left" | "right" | "both" | "ask";

export type Side = "left" | "right";

/** The person's choices where neither value is clearly stricter, by `pickKey`. */
export type Picks = Record<string, Side>;

export const pickKey = (rowKey: string, path: string) => `${rowKey}|${path}`;

export interface StrictField {
  path: string;
  left?: string;
  right?: string;
  result?: string;
  from: Source;
}

/** A row of a stricter-wins merge: `left` and `right` may have had different IDs. */
export interface StrictRow extends DiffRow {
  /** The right side's setting ID when it isn't the left's. */
  rightId?: string;
}

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => !!v && typeof v === "object" && !Array.isArray(v);
const lower = (v: unknown) => String(v).toLowerCase();

// ---------------------------------------------------------------------------------------------------
// Compliance rules

interface Expect {
  op?: string;
  value?: unknown;
  values?: unknown[];
  min?: number;
  max?: number;
  text?: string;
}

/** The expectations both sides' compliance profiles have, by what they test. */
export interface Checks {
  left: Map<string, Expect[]>;
  right: Map<string, Expect[]>;
}

const regKey = (hive: string, key: unknown, name: unknown) => `reg|${hive}|${lower(key)}|${lower(name)}`;

function expectations(settings: Setting[]): Map<string, Expect[]> {
  const out = new Map<string, Expect[]>();
  for (const s of settings) {
    if (!s.type.startsWith("desktop.compliance_profile@")) continue;
    const rules = (s.value as { profile?: { rules?: { check?: Obj }[] } } | null)?.profile?.rules;
    for (const { check } of Array.isArray(rules) ? rules : []) {
      if (!check || !isObj(check.expect)) continue;
      let key: string;
      if (check.type === "registry" && check.value_name !== undefined) key = regKey(check.hive === "HKLM" ? "HKLM" : "USER", check.key, check.value_name);
      else if (check.type === "sysctl") key = `sysctl|${check.key}`;
      else continue;
      out.set(key, [...(out.get(key) ?? []), check.expect as Expect]);
    }
  }
  return out;
}

export const checksOf = (left: Setting[], right: Setting[]): Checks => ({ left: expectations(left), right: expectations(right) });

const num = (v: unknown): number | null => {
  if (typeof v === "number") return v;
  const m = typeof v === "string" ? /^\s*(-?\d+(?:\.\d+)?)s?\s*$/.exec(v) : null;
  return m ? Number(m[1]) : null;
};

const sameScalar = (a: unknown, b: unknown) => {
  const [x, y] = [num(a), num(b)];
  return x !== null && y !== null ? x === y : scalar(a) === scalar(b);
};

/** Does a value meet an expectation? `null`: can't tell here. */
function meets(v: unknown, e: Expect): boolean | null {
  const n = num(v);
  switch (e.op) {
    case "exists":
      return true;
    case "absent":
      return false;
    case "equals":
      return sameScalar(v, e.value);
    case "not_equals":
      return !sameScalar(v, e.value);
    case "one_of":
      return (e.values ?? []).some((x) => sameScalar(v, x));
    case "at_least":
      return n === null ? null : n >= Number(e.value);
    case "at_most":
      return n === null ? null : n <= Number(e.value);
    case "between":
      return n === null ? null : n >= Number(e.min) && n <= Number(e.max);
    case "contains":
      return typeof v === "string" ? v.includes(e.text ?? "") : null;
    default:
      return null;
  }
}

/** The stricter of two values by the rules that test it. A side wins when only its value meets every rule
 * of both sides; when both do, rules with a direction (at least, at most, between) decide. */
function byChecks(a: unknown, b: unknown, left: Expect[], right: Expect[]): Side | null {
  const all = [...left, ...right];
  if (!all.length) return null;
  const ra = all.map((e) => meets(a, e));
  const rb = all.map((e) => meets(b, e));
  if (ra.includes(null) || rb.includes(null)) return null;
  const okA = ra.every(Boolean);
  const okB = rb.every(Boolean);
  // An exact value that only one side asks for says nothing about the other side's value.
  const directed = all.every((e) => e.op === "at_least" || e.op === "at_most" || e.op === "between");
  if (okA !== okB) return (left.length && right.length) || directed ? (okA ? "left" : "right") : null;
  if (!okA) return null;
  const dirs = new Set(all.flatMap((e) => (e.op === "at_least" ? [1] : e.op === "at_most" || e.op === "between" ? [-1] : [])));
  const [x, y] = [num(a), num(b)];
  if (dirs.size !== 1 || x === null || y === null || x === y) return null;
  return x * [...dirs][0] > y * [...dirs][0] ? "left" : "right";
}

// ---------------------------------------------------------------------------------------------------
// Values

type Decision = { from: Exclude<Source, "same">; value?: unknown };

const side = (s: Side | null): Decision => ({ from: s ?? "ask" });

/** The stricter of two values that differ, both set. */
function decide(a: unknown, b: unknown, st: Stricter | undefined): Decision {
  const has = (list: (number | string)[] | undefined, v: unknown) => !!list?.some((x) => sameScalar(x, v));
  if (!st) return { from: "ask" };
  if (has(st.weakest, a) !== has(st.weakest, b)) return side(has(st.weakest, a) ? "right" : "left");
  if (has(st.strictest, a) !== has(st.strictest, b)) return side(has(st.strictest, a) ? "left" : "right");
  // Two names for the same extreme (0 and -1 for "never"): nothing to choose between.
  if (has(st.weakest, a) || has(st.strictest, a)) return { from: "left" };
  if (Array.isArray(st.order)) {
    const chains = (Array.isArray(st.order[0]) ? st.order : [st.order]) as string[][];
    for (const c of chains) {
      const [i, j] = [c.indexOf(String(a)), c.indexOf(String(b))];
      if (i >= 0 && j >= 0) return side(i > j ? "left" : "right");
    }
    return { from: "ask" };
  }
  switch (st.order) {
    case "higher":
    case "lower": {
      const [x, y] = [num(a), num(b)];
      if (x === null || y === null) return { from: "ask" };
      return side(x > y === (st.order === "higher") ? "left" : "right");
    }
    case "on":
    case "off":
      return typeof a === "boolean" && typeof b === "boolean" ? side(a === (st.order === "on") ? "left" : "right") : { from: "ask" };
    case "union":
      return Array.isArray(a) && Array.isArray(b) ? { from: "both", value: [...a, ...b.filter((x) => !a.some((y) => canonical(x) === canonical(y)))] } : { from: "ask" };
    default:
      return { from: "ask" };
  }
}

/** A right granted to fewer accounts is stricter; a "deny" right given to more is. */
function decideRight(a: Obj, b: Obj): Decision | { from: "same" } {
  const sids = (x: Obj) => new Set((Array.isArray(x.principals) ? x.principals : []).map((s) => lower(s).replace(/^\*/, "")));
  const [x, y] = [sids(a), sids(b)];
  const inside = (p: Set<string>, q: Set<string>) => [...p].every((v) => q.has(v));
  if (inside(x, y) && inside(y, x)) return { from: "same" };
  const deny = /^SeDeny/i.test(String(a.right));
  if (deny) {
    if (inside(y, x)) return { from: "left" };
    if (inside(x, y)) return { from: "right" };
    const both = [...(a.principals as unknown[]), ...(b.principals as unknown[]).filter((s) => !x.has(lower(s).replace(/^\*/, "")))];
    return { from: "both", value: { ...a, principals: both } };
  }
  return side(inside(x, y) ? "left" : inside(y, x) ? "right" : null);
}

/** Auditing more is stricter: success on one side and failure on the other make both. */
function decideAudit(a: Obj, b: Obj): Decision {
  const bits = (x: Obj) => ({ none: 0, success: 1, failure: 2, success_and_failure: 3 })[String(x.audit)];
  const [x, y] = [bits(a), bits(b)];
  if (x === undefined || y === undefined) return { from: "ask" };
  if ((x | y) === x) return { from: "left" };
  if ((x | y) === y) return { from: "right" };
  return { from: "both", value: { ...a, audit: "success_and_failure" } };
}

interface Ctx {
  rowKey: string;
  picks: Picks;
  checks: Checks;
  /** `HKLM` or `USER`: where the setting's registry values are. */
  hive: string;
  fields: StrictField[];
}

const text = (v: unknown): string | undefined => {
  if (v === undefined) return undefined;
  const flat = flatten(v);
  return flat.size === 1 && flat.has("") ? flat.get("") : [...flat].map(([k, x]) => `${k}: ${x}`).join("; ");
};

/** Records a field and gives its merged value. */
function settle(ctx: Ctx, path: string, a: unknown, b: unknown, d: Decision | { from: "same" }, show: (v: unknown) => unknown = (v) => v): unknown {
  const from = d.from;
  const pick = from === "ask" ? (ctx.picks[pickKey(ctx.rowKey, path)] ?? "left") : from;
  const value = pick === "both" ? (d as Decision).value : pick === "right" ? b : a;
  const shown = (v: unknown) => (v === undefined ? undefined : text(show(v)));
  ctx.fields.push({ path, left: shown(a), right: shown(b), result: shown(value), from });
  return value;
}

/** Merges one field. A value only one side sets is taken, except where the schema says to ask. */
function mergeField(ctx: Ctx, path: string, a: unknown, b: unknown, sch: JsonSchema | undefined): unknown {
  const st = sch?.["x-stricter"];
  if (sch?.["x-key"]) return mergeList(ctx, path, a, b, sch["x-key"], st);
  if (st?.order === "checks") return mergeMap(ctx, path, a, b);
  if (sch?.properties && (a === undefined || isObj(a)) && (b === undefined || isObj(b))) return mergeObject(ctx, path, a as Obj | undefined, b as Obj | undefined, sch);
  // A field left out has its default, which may be the stricter value.
  if (st && sch?.default !== undefined) {
    a ??= sch.default;
    b ??= sch.default;
  }
  if (canonical(a) === canonical(b)) return settle(ctx, path, a, b, { from: "same" });
  if (a === undefined || b === undefined) return settle(ctx, path, a, b, st?.order === "ask" ? { from: "ask" } : side(a === undefined ? "right" : "left"));
  return settle(ctx, path, a, b, decide(a, b, st));
}

function mergeObject(ctx: Ctx, path: string, a: Obj | undefined, b: Obj | undefined, sch: JsonSchema): Obj | undefined {
  const out: Obj = {};
  for (const k of new Set([...Object.keys(a ?? {}), ...Object.keys(b ?? {})])) {
    const v = mergeField(ctx, `${path}.${k}`, a?.[k], b?.[k], sch.properties?.[k]);
    if (v !== undefined) out[k] = v;
  }
  return out;
}

/** Lists whose entries have a name of their own: entries of both sides, each decided alone. */
function mergeList(ctx: Ctx, path: string, a: unknown, b: unknown, key: string[], st: Stricter | undefined): unknown {
  const id = (x: unknown) => key.map((k) => lower((x as Obj)[k] ?? "").replace(/^\{(.*)\}$/, "$1")).join("\\");
  const name = (x: unknown) => key.map((k) => String((x as Obj)[k] ?? "")).join("\\");
  const show = (x: unknown) => {
    const rest = Object.entries(x as Obj).filter(([k]) => !key.includes(k) && k !== "type");
    return rest.length === 1 ? rest[0][1] : rest.length ? Object.fromEntries(rest) : ((x as Obj).type ?? "");
  };
  const index = (l: unknown) => new Map((Array.isArray(l) ? l : []).map((x) => [id(x), x as Obj]));
  const [la, lb] = [index(a), index(b)];
  const out: unknown[] = [];
  for (const k of new Set([...la.keys(), ...lb.keys()])) {
    const [x, y] = [la.get(k), lb.get(k)];
    const p = `${path}[${name(x ?? y)}]`;
    let d: Decision | { from: "same" };
    if (!x || !y) d = side(x ? "left" : "right");
    else if (st?.order === "user_rights") d = decideRight(x, y);
    else if (st?.order === "audit") d = decideAudit(x, y);
    else if (canonical(show(x)) === canonical(show(y)) && x.type === y.type) d = { from: "same" };
    else if (st?.order === "checks" && x.type === y.type && x.data !== undefined && y.data !== undefined) {
      const at = regKey(ctx.hive, String(x.key).replace(/^HKLM\\/i, ""), x.name);
      d = side(byChecks(x.data, y.data, ctx.checks.left.get(at) ?? [], ctx.checks.right.get(at) ?? []));
    } else d = { from: "ask" };
    if (x && y && d.from === "left" && canonical(show(x)) === canonical(show(y))) d = { from: "same" };
    out.push(settle(ctx, p, x, y, d, show));
  }
  return out;
}

/** Named values without a schema of their own (kernel parameters). */
function mergeMap(ctx: Ctx, path: string, a: unknown, b: unknown): unknown {
  const [x, y] = [(a ?? {}) as Obj, (b ?? {}) as Obj];
  const out: Obj = {};
  for (const k of new Set([...Object.keys(x), ...Object.keys(y)])) {
    const at = `sysctl|${k}`;
    let d: Decision | { from: "same" };
    if (x[k] === undefined || y[k] === undefined) d = side(x[k] === undefined ? "right" : "left");
    else if (sameScalar(x[k], y[k])) d = { from: "same" };
    else d = side(byChecks(x[k], y[k], ctx.checks.left.get(at) ?? [], ctx.checks.right.get(at) ?? []));
    out[k] = settle(ctx, `${path}[${k}]`, x[k], y[k], d);
  }
  return out;
}

// ---------------------------------------------------------------------------------------------------
// Settings

const platformKey = (s: Setting, sch?: JsonSchema) => [...settingPlatforms(s, sch)].sort().join(",");

/** Settings with the same key say different things about the same part of the device. Null: this type is
 * only matched by its ID. */
function mergeKey(s: Setting, sch: JsonSchema | undefined): string | null {
  const by = sch?.["x-merge"];
  if (!by || !isObj(s.value)) return null;
  const v = s.value;
  return [s.type, s.scope ?? "", platformKey(s, sch), ...by.map((f) => lower(v[f] ?? sch.properties?.[f]?.default ?? ""))].join("|");
}

/** The merged value of a row both sides have, and how each field was decided. */
export function strictMerge(row: DiffRow, schema: JsonSchema | undefined, checks: Checks, picks: Picks): { setting: Setting; fields: StrictField[] } {
  const l = row.left!;
  const r = row.right!;
  const ctx: Ctx = { rowKey: row.key, picks, checks, hive: (l.value as Obj | null)?.scope === "users" ? "USER" : "HKLM", fields: [] };
  if (schema && mergeKey(l, schema) !== null && mergeKey(l, schema) === mergeKey(r, schema)) {
    const value = mergeObject(ctx, "value", l.value as Obj, r.value as Obj, schema);
    return { setting: { ...structuredClone(l), value: structuredClone(value) }, fields: ctx.fields };
  }
  // Not a type whose values can be mixed, or for other platforms: one side as a whole.
  if (sameSetting(l, r)) return { setting: structuredClone(l), fields: [] };
  const whole = ctx.picks[pickKey(row.key, "")] ?? "left";
  const fields = [{ path: "", from: "ask" as const, result: whole }];
  return { setting: structuredClone(whole === "left" ? l : r), fields };
}

/** One side's settings with those that say different things about the same part put together, unless they
 * contradict each other. */
function fold(list: Setting[], schemaFor: SchemaLookup): Setting[] {
  const none: Checks = { left: new Map(), right: new Map() };
  const out: Setting[] = [];
  for (const s of list) {
    const sch = schemaFor(s.type);
    const key = mergeKey(s, sch);
    const at = key === null ? -1 : out.findIndex((x) => mergeKey(x, schemaFor(x.type)) === key);
    if (at >= 0) {
      const m = strictMerge(settingRow("", out[at], s), sch, none, {});
      if (m.fields.every((f) => f.from === "same" || f.left === undefined || f.right === undefined)) {
        out[at] = m.setting;
        continue;
      }
    }
    out.push(s);
  }
  return out;
}

/** The rows of a stricter-wins merge. Unlike `diffSettings`, settings with different IDs meet in one row
 * when their type can be merged and they cover the same thing on the same platforms. Settings for
 * different platforms, and compliance profiles, are kept side by side. */
export function strictRows(left: Setting[], right: Setting[], schemaFor: SchemaLookup): StrictRow[] {
  const l = fold(left, schemaFor);
  const rest = fold(right, schemaFor);
  const rows: StrictRow[] = [];
  const used = new Set<string>();
  const add = (a?: Setting, b?: Setting) => {
    const s = (a ?? b)!;
    const base = `strict:${s.type}#${settingId(s)}`;
    let key = base;
    for (let n = 2; used.has(key); n++) key = `${base}#${n}`;
    used.add(key);
    const row: StrictRow = settingRow(key, a, b);
    if (a && b && settingId(a) !== settingId(b)) row.rightId = settingId(b);
    rows.push(row);
  };
  const take = (f: (b: Setting) => boolean) => {
    const at = rest.findIndex(f);
    return at < 0 ? undefined : rest.splice(at, 1)[0];
  };
  for (const a of l) {
    const sch = schemaFor(a.type);
    const key = mergeKey(a, sch);
    const sameId = (b: Setting) => b.type === a.type && settingId(b) === settingId(a) && (b.scope ?? "") === (a.scope ?? "");
    const overlap = (b: Setting) => settingPlatforms(a, sch).some((p) => settingPlatforms(b, sch).includes(p));
    if (/^(desktop|android)\.compliance_profile@/.test(a.type)) {
      // Both sides' checks stay: a device can hold several profiles.
      add(a, take((x) => sameId(x) && sameSetting(a, x)));
      continue;
    }
    const b = (key !== null ? (take((x) => sameId(x) && mergeKey(x, sch) === key) ?? take((x) => x.type === a.type && mergeKey(x, sch) === key)) : undefined) ?? take((x) => sameId(x) && overlap(x));
    add(a, b);
  }
  rest.forEach((b) => add(undefined, b));
  return rows;
}

/** Two settings of a type can't share an ID in a policy: the later one gets a number. */
export function uniqueIds(settings: Setting[]): Setting[] {
  const key = (s: Setting, id: string) => `${s.type}#${id}`;
  const used = new Set<string>();
  const given = new Set(settings.map((s) => key(s, settingId(s))));
  return settings.map((s) => {
    const id = settingId(s);
    if (!used.has(key(s, id))) {
      used.add(key(s, id));
      return s;
    }
    let n = 2;
    while (used.has(key(s, `${id}-${n}`)) || given.has(key(s, `${id}-${n}`))) n++;
    used.add(key(s, `${id}-${n}`));
    return { ...s, id: `${id}-${n}` };
  });
}
