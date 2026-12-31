// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// What a form's unsaved edits change, as a list of "field: from -> to" for the save bar (saveBar.tsx).
// Pure functions: `formChanges` for a plain form, `policyChanges` for a policy's settings.
import type { JsonSchema, Setting } from "./api";
import { formatDuration, isTimeUnit } from "./duration";
import { t } from "./i18n";
import { canonical, diffSettings } from "./policyMerge";
import { enumLabel, humanize } from "./schemaForm";
import type { SchemaLookup } from "./settingPlatforms";
import { sidName } from "./sids";
import { platformLabel } from "./ui";

/** One changed field. `from` or `to` missing: there was, or will be, no value. */
export interface Change {
  /** What the field belongs to (a policy's setting); changes of one group are listed together. */
  group?: string;
  label: string;
  from?: string;
  to?: string;
}

/** How a form's field reads in the list. */
export interface FieldInfo {
  label: string;
  /** Never show the value, only that it was changed or cleared. */
  secret?: boolean;
  /** The words for a value, e.g. a choice's label. */
  text?: (v: unknown) => string | undefined;
}

const HIDDEN = "••••••";

/** Field names whose text is a secret, so the list never shows it. Numbers such as a minimum length are not. */
const SECRET = /pass(word|phrase|code)|secret|token|psk|(private|shared|api)_?key/i;

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);
const isEmpty = (v: unknown) => v === undefined || v === null || v === "" || (Array.isArray(v) && v.length === 0);

/** One value as the list shows it, or undefined when there is none. */
function valueText(v: unknown, schema?: JsonSchema): string | undefined {
  if (isEmpty(v)) return undefined;
  if (schema?.["x-pick"] === "windows_sid" && Array.isArray(v)) return v.map((x) => sidName(String(x)) ?? String(x)).join(", ");
  if (typeof v === "boolean") return v ? t("Yes") : t("No");
  if (Array.isArray(v)) return v.map((x) => valueText(x, { ...schema?.items, "x-enum-descriptions": schema?.["x-enum-descriptions"] ?? schema?.items?.["x-enum-descriptions"] }) ?? "").join(", ");
  if (isObj(v)) return JSON.stringify(v);
  const unit = schema?.["x-unit"];
  if (typeof v === "number" && isTimeUnit(unit)) return formatDuration(v, unit);
  if (schema?.["x-enum-descriptions"]?.[String(v)]) return enumLabel(schema, v);
  return String(v);
}

/** The name an entry of a list goes by, if it has one. */
function entryName(v: unknown): string | undefined {
  if (!isObj(v)) return undefined;
  const named = Object.entries(v).filter(([, x]) => typeof x === "string" && x);
  for (const k of ["title", "name", "ssid", "id", "group", "packagename"]) {
    const hit = named.find(([n]) => n.toLowerCase() === k);
    if (hit) return hit[1] as string;
  }
  return undefined;
}

const join = (path: string, name: string) => (path ? `${path} › ${name}` : name);

function diffValue(before: unknown, after: unknown, path: string, key: string, schema: JsonSchema | undefined, out: Change[]): void {
  // What the server fills in at publish is no edit of the person's.
  if (schema?.readOnly || canonical(before) === canonical(after) || (isEmpty(before) && isEmpty(after))) return;
  if ((isObj(before) || isEmpty(before)) && (isObj(after) || isEmpty(after)) && (isObj(before) || isObj(after))) {
    const a = (before || {}) as Obj;
    const b = (after || {}) as Obj;
    const at = out.length;
    for (const k of new Set([...Object.keys(a), ...Object.keys(b)])) {
      const s = schema?.properties?.[k] ?? (isObj(schema?.additionalProperties) ? (schema.additionalProperties as JsonSchema) : undefined);
      diffValue(a[k], b[k], join(path, s?.title ?? humanize(k)), k, s, out);
    }
    // An empty object that came or went has no field to show.
    if (out.length === at && !schema?.properties && (!isObj(before) || !isObj(after))) out.push({ label: path, from: isObj(before) ? t("Set") : undefined, to: isObj(after) ? t("Set") : undefined });
    return;
  }
  const a = isEmpty(before) ? [] : before;
  const b = isEmpty(after) ? [] : after;
  if (Array.isArray(a) && Array.isArray(b) && [...a, ...b].some(isObj)) {
    // Leave out what both lists start and end with, so an entry taken out of the middle reads as one change.
    let start = 0;
    while (start < a.length && start < b.length && canonical(a[start]) === canonical(b[start])) start++;
    let end = 0;
    while (end < a.length - start && end < b.length - start && canonical(a[a.length - 1 - end]) === canonical(b[b.length - 1 - end])) end++;
    for (let i = start; i < Math.max(a.length, b.length) - end; i++) {
      const x = i < a.length - end ? a[i] : undefined;
      const y = i < b.length - end ? b[i] : undefined;
      const name = join(path, entryName(x) ?? entryName(y) ?? `#${i + 1}`);
      if (y === undefined) out.push({ label: name, from: t("In the list"), to: t("Removed") });
      else if (x === undefined && !isObj(y)) out.push({ label: name, to: valueText(y) });
      else {
        const at = out.length;
        diffValue(x, y, name, key, schema?.items, out);
        if (out.length === at && x === undefined) out.push({ label: name, to: t("In the list") });
      }
    }
    return;
  }
  const secret = SECRET.test(key) && [before, after].some((v) => typeof v === "string");
  const text = (v: unknown) => (secret ? (isEmpty(v) ? undefined : HIDDEN) : valueText(v, schema));
  out.push({ label: path, from: text(before), to: text(after) });
}

/** What changed between two states of a form, in the order of `fields`. Keys not named there are not compared. */
export function formChanges<T extends object>(before: T, after: T, fields: Partial<Record<keyof T, string | FieldInfo>>): Change[] {
  const out: Change[] = [];
  for (const k of Object.keys(fields) as (keyof T & string)[]) {
    const f = fields[k]!;
    const info: FieldInfo = typeof f === "string" ? { label: f } : f;
    const [a, b] = [before[k], after[k]];
    if (canonical(a) === canonical(b) || (isEmpty(a) && isEmpty(b))) continue;
    if (info.secret) out.push({ label: info.label, from: isEmpty(a) ? undefined : HIDDEN, to: isEmpty(b) ? undefined : HIDDEN });
    else if (info.text) out.push({ label: info.label, from: info.text(a), to: info.text(b) });
    else diffValue(a, b, info.label, k, undefined, out);
  }
  return out;
}

/** What changed between two lists of a policy's settings, grouped by setting. */
export function policyChanges(before: Setting[], after: Setting[], schemaFor: SchemaLookup): Change[] {
  const out: Change[] = [];
  for (const row of diffSettings(before, after)) {
    if (row.status === "same") continue;
    const schema = schemaFor(row.type);
    const title = schema?.title ?? row.type;
    const group = row.id === "default" ? title : `${title} (${row.id})`;
    const own: Change[] = [];
    if (row.status === "left_only") own.push({ label: t("Setting"), from: t("In the policy"), to: t("Removed") });
    else {
      if (row.status === "right_only") own.push({ label: t("Setting"), to: t("In the policy") });
      diffValue(row.left?.value, row.right?.value, "", "", schema, own);
      const platforms = (s?: Setting) => (s?.platforms?.length ? [...s.platforms].sort().map(platformLabel).join(", ") : undefined);
      if (platforms(row.left) !== platforms(row.right)) own.push({ label: t("Platforms"), from: platforms(row.left), to: platforms(row.right) });
      if ((row.left?.scope ?? "") !== (row.right?.scope ?? "")) own.push({ label: t("Scope"), from: row.left?.scope && humanize(row.left.scope), to: row.right?.scope && humanize(row.right.scope) });
    }
    out.push(...own.map((c) => ({ ...c, group, label: c.label || t("Value") })));
  }
  return out;
}
