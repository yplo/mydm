// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Rows for exporting a policy's or template's settings, and a comparison, to CSV or Excel for review
// (PLAN.md, "Compare and merge policies": export for review).

import type { JsonSchema, Setting } from "./api";
import { t } from "./i18n";
import { type Choice, type DiffRow, effectiveChoice, flatten, scalar } from "./policyMerge";
import { settingPlatforms } from "./settingPlatforms";
import type { Cell, Sheet } from "./sheet";

export type SchemaLookup = (type: string) => JsonSchema | undefined;

/** A control reference: a framework and its control id (compliance rules carry these). */
export interface Reference {
  framework: string;
  id: string;
}

const FRAMEWORKS: Record<string, string> = {
  cis: "CIS", // i18n-ignore: framework names
  pci_dss_4: "PCI DSS 4.0", // i18n-ignore
  nist_800_53r5: "NIST SP 800-53 Rev. 5", // i18n-ignore
  nist_800_171: "NIST SP 800-171", // i18n-ignore
  iso_27001: "ISO/IEC 27001", // i18n-ignore
  stig: "DISA STIG", // i18n-ignore
};

export const frameworkName = (f: string) => FRAMEWORKS[f] ?? f;

function refsOf(v: unknown): Reference[] {
  if (!Array.isArray(v)) return [];
  return v.filter((r): r is Reference => !!r && typeof r === "object" && typeof r.framework === "string" && typeof r.id === "string");
}

/** CIS ids in one column (several joined with "; "), every other framework in the next. */
export function splitRefs(refs: Reference[]): [string, string] {
  const cis = refs.filter((r) => r.framework === "cis").map((r) => r.id);
  const other = refs.filter((r) => r.framework !== "cis").map((r) => `${frameworkName(r.framework)} ${r.id}`);
  return [cis.join("; "), other.join("; ")];
}

/** The schema of a field path such as `value.networks[0].ssid`. */
export function fieldSchema(schema: JsonSchema | undefined, path: string): JsonSchema | undefined {
  let s = schema;
  for (const part of path.replace(/^value\.?/, "").split(/\.|(?=\[)/)) {
    if (!s || !part) continue;
    if (/^\[\d+\]$/.test(part)) s = s.items;
    else s = s.properties?.[part] ?? (typeof s.additionalProperties === "object" ? s.additionalProperties : undefined);
  }
  return s === schema ? undefined : s;
}

/** A compliance rule's check in one line: `registry: path=…, name=…, expect.op=equals, …`. */
export function checkSummary(check: unknown): string {
  if (!check || typeof check !== "object") return scalar(check);
  const { type, ...rest } = check as Record<string, unknown>;
  const parts = [...flatten(rest)].map(([k, v]) => `${k}=${v}`);
  return `${scalar(type ?? "")}: ${parts.join(", ")}`;
}

interface Rule {
  id?: string;
  title?: string;
  severity?: string;
  check?: unknown;
  references?: unknown;
}

/** The rules of a compliance profile setting (`value.profile.rules`), if it is one. */
function rulesOf(value: unknown): Rule[] | null {
  const rules = (value as { profile?: { rules?: unknown } } | undefined)?.profile?.rules;
  return Array.isArray(rules) ? (rules as Rule[]) : null;
}

/** A setting's value without its compliance rules (they get a row each). */
function withoutRules(value: unknown): unknown {
  if (!rulesOf(value)) return value;
  const v = structuredClone(value) as { profile: Record<string, unknown> };
  delete v.profile.rules;
  return v;
}

export interface FieldRow {
  field: string;
  value: string;
  description: string;
  refs: Reference[];
}

/** One row per field of a setting, and one per compliance rule. */
export function fieldRows(s: Setting, schema: JsonSchema | undefined): FieldRow[] {
  const out: FieldRow[] = [];
  const own = refsOf((s as { references?: unknown }).references);
  for (const [path, value] of flatten(withoutRules(s.value), "value")) {
    const fs = fieldSchema(schema, path);
    out.push({ field: path.replace(/^value\.?/, "") || "value", value, description: fs?.title ?? fs?.description ?? "", refs: [] });
  }
  for (const r of rulesOf(s.value) ?? []) {
    out.push({
      field: t("Rule {id}", { id: r.id ?? "?" }),
      value: checkSummary(r.check),
      description: [r.title, r.severity ? t("severity: {severity}", { severity: r.severity }) : ""].filter(Boolean).join(" · "),
      refs: refsOf(r.references),
    });
  }
  if (own.length) {
    if (out.length) out[0].refs = [...own, ...out[0].refs];
    else out.push({ field: "", value: "", description: "", refs: own });
  }
  return out;
}

const platformsText = (s: Setting, schema?: JsonSchema) => settingPlatforms(s, schema).join(", ");

/** The settings of a policy version or template as one sheet. */
export function settingsSheet(name: string, settings: Setting[], schemaFor: SchemaLookup): Sheet {
  const rows: Cell[][] = [];
  for (const s of settings) {
    const sch = schemaFor(s.type);
    const fields = fieldRows(s, sch);
    for (const f of fields.length ? fields : [{ field: "", value: "", description: "", refs: [] }]) {
      const [cis, other] = splitRefs(f.refs);
      rows.push([sch?.title ?? s.type, s.type, s.id || "default", platformsText(s, sch), f.field, f.value, f.description || sch?.description || "", cis, other]);
    }
  }
  return {
    name,
    header: [t("Setting"), t("Setting type"), t("Setting ID"), t("Platforms"), t("Field"), t("Value"), t("Description"), t("CIS control"), t("Other references")],
    rows,
  };
}

export const statusLabel = (s: DiffRow["status"]) =>
  ({ same: t("Same on both sides"), different: t("Different"), left_only: t("Only on the left"), right_only: t("Only on the right") })[s];

export const choiceLabel = (c: Choice) => ({ left: t("Left"), right: t("Right"), strict: t("Stricter"), omit: t("Leave out") })[c];

/** A comparison as one sheet: a row per field, with both values, the status and the merge choice. */
export function diffSheet(rows: DiffRow[], choices: Record<string, Choice>, leftName: string, rightName: string, schemaFor: SchemaLookup, onlyDifferences = false): Sheet {
  const out: Cell[][] = [];
  for (const r of rows) {
    const sch = schemaFor(r.type);
    const choice = choiceLabel(effectiveChoice(r, choices[r.key]));
    const leftRules = new Map((rulesOf(r.left?.value) ?? []).map((x) => [x.id, x]));
    const rightRules = new Map((rulesOf(r.right?.value) ?? []).map((x) => [x.id, x]));
    for (const f of r.fields) {
      // Compliance rules are compared rule by rule below.
      if (/^value\.profile\.rules\[/.test(f.path)) continue;
      if (onlyDifferences && f.same) continue;
      const fs = fieldSchema(sch, f.path);
      out.push([sch?.title ?? r.type, r.type, r.id, f.path.replace(/^value\.?/, "") || "value", f.left ?? "", f.right ?? "", f.same ? t("Same") : t("Different"), choice, fs?.title ?? "", ""]);
    }
    for (const id of new Set([...leftRules.keys(), ...rightRules.keys()])) {
      const a = leftRules.get(id);
      const b = rightRules.get(id);
      const ca = a ? checkSummary(a.check) : "";
      const cb = b ? checkSummary(b.check) : "";
      const same = !!a && !!b && ca === cb && (a.severity ?? "") === (b.severity ?? "");
      if (onlyDifferences && same) continue;
      const [cis] = splitRefs(refsOf((a ?? b)!.references));
      out.push([sch?.title ?? r.type, r.type, r.id, t("Rule {id}", { id: id ?? "?" }), ca, cb, same ? t("Same") : !a ? t("Only on the right") : !b ? t("Only on the left") : t("Different"), choice, (a ?? b)!.title ?? "", cis]);
    }
  }
  return {
    name: t("Comparison"),
    header: [t("Setting"), t("Setting type"), t("Setting ID"), t("Field"), leftName, rightName, t("Status"), t("Merge choice"), t("Description"), t("CIS control")],
    rows: out,
  };
}
