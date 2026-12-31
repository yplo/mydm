// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The compliance profile editor's logic (docs/design/compliance-configuration.md, "Tailoring"):
// read a compliance_profile@1 value, describe its rules and checks in words, and turn rules off or
// change their expected value through the profile's `tailoring` list, always with a reason. The
// rules themselves are never edited here: they come from a template or an import, and the server
// checks every tailoring entry at publish.

import { t } from "./i18n";
import { withSidNames } from "./sids";

export interface Expect {
  op: string;
  value?: string | number;
  values?: (string | number)[];
  min?: number;
  max?: number;
  text?: string;
  pattern?: string;
}

export interface Check {
  type: string;
  expect?: Expect | Record<string, unknown>;
  [k: string]: unknown;
}

export interface Reference {
  framework: string;
  id: string;
}

export interface Rule {
  id: string;
  title: string;
  reference?: string;
  level?: number;
  severity?: string;
  check: Check;
  remediation?: { setting_type: string; value: unknown };
  references?: Reference[];
}

export interface Tailoring {
  rule_id: string;
  enabled?: boolean;
  expect?: Expect;
  remediation_value?: unknown;
  reason: string;
}

export interface Profile {
  id: string;
  version: number;
  name: string;
  benchmark?: unknown;
  rules: Rule[];
  tailoring?: Tailoring[];
  [k: string]: unknown;
}

/** A value the editor can work with, or null for anything that isn't a profile yet. */
export function asProfile(v: unknown): Profile | null {
  if (!v || typeof v !== "object" || Array.isArray(v)) return null;
  const p = v as Profile;
  return Array.isArray(p.rules) ? p : null;
}

/** Checks whose expected value tailoring may replace (the agent honours `expect` only for these). */
export const TAILORABLE = ["registry", "sysctl", "security_policy", "android"];

/** The comparison of an expectation, in words with the value: "at least 14". */
export function describeExpect(e: Expect | undefined): string {
  if (!e || typeof e !== "object") return "";
  const list = (xs?: (string | number)[]) => withSidNames((xs ?? []).join(", "));
  switch (e.op) {
    case "exists":
      return t("exists");
    case "absent":
      return t("absent");
    case "equals":
      return `= ${e.value}`;
    case "not_equals":
      return `≠ ${e.value}`;
    case "at_least":
      return `≥ ${e.value}`;
    case "at_most":
      return `≤ ${e.value}`;
    case "one_of":
      return t("one of {values}", { values: list(e.values) });
    case "contains":
      return t("contains {text}", { text: e.text ?? "" });
    case "between":
      return `${e.min}–${e.max}`;
    case "set_equals":
      return t("exactly {values}", { values: list(e.values) });
    case "matches":
      return t("matches {pattern}", { pattern: e.pattern ?? "" });
    default:
      return e.op ?? "";
  }
}

/** What a check tests, in one line: the thing tested and the expectation. */
export function describeCheck(c: Check): string {
  const s = (k: string) => (typeof c[k] === "string" ? (c[k] as string) : "");
  const e = c.expect as Expect | undefined;
  switch (c.type) {
    case "registry":
      return `${s("hive")}\\${s("key")}${c.value_name ? `\\${s("value_name")}` : ""} ${describeExpect(e)}`.trim();
    case "sysctl":
      return `${s("key")} ${describeExpect(e)}`.trim();
    case "security_policy":
      return `[${s("section")}] ${s("key")} ${describeExpect(e)}`.trim();
    case "android":
      return `${s("fact")} ${describeExpect(e)}`.trim();
    case "package":
      return c.installed ? t("{name} installed", { name: s("name") }) : t("{name} not installed", { name: s("name") });
    case "service":
    case "kernel_module":
      return s("name");
    case "file":
    case "mount":
      return s("path");
    case "audit_policy":
      return s("subcategory");
    case "antimalware": {
      const want = c.expect as { products?: string[] } | undefined;
      return want?.products?.length ? t("anti-malware on: {products}", { products: want.products.join(", ") }) : t("any anti-malware on");
    }
    default:
      return c.type;
  }
}

/** The tailoring entry of a rule, if any. */
export function tailoringOf(p: Profile, ruleId: string): Tailoring | undefined {
  return (p.tailoring ?? []).find((t) => t.rule_id === ruleId);
}

/** Whether a rule counts (not turned off by tailoring). */
export function isEnabled(p: Profile, ruleId: string): boolean {
  return tailoringOf(p, ruleId)?.enabled !== false;
}

/** The expectation in effect: the tailored one, else the rule's own. */
export function effectiveExpect(p: Profile, r: Rule): Expect | undefined {
  return tailoringOf(p, r.id)?.expect ?? (r.check.expect as Expect | undefined);
}

/**
 * A new profile with the rule's tailoring changed. `patch` null removes the entry (back to the
 * benchmark); otherwise its fields replace the entry's. An entry that would change nothing
 * (enabled and no new value) is dropped too, so the list only holds real deviations.
 */
export function setTailoring(p: Profile, ruleId: string, patch: Partial<Tailoring> | null): Profile {
  const rest = (p.tailoring ?? []).filter((t) => t.rule_id !== ruleId);
  if (patch === null) return { ...p, tailoring: rest };
  const old = tailoringOf(p, ruleId);
  const next: Tailoring = { ...(old ?? { rule_id: ruleId, reason: "" }), ...patch, rule_id: ruleId };
  if (next.enabled === true) delete next.enabled;
  const changesNothing = next.enabled === undefined && next.expect === undefined && next.remediation_value === undefined;
  return { ...p, tailoring: changesNothing ? rest : [...rest, next] };
}

/** Tailoring entries that the server would refuse: no reason, or a rule the profile doesn't have. */
export function tailoringProblems(p: Profile): string[] {
  const ids = new Set(p.rules.map((r) => r.id));
  const out: string[] = [];
  for (const t of p.tailoring ?? []) {
    if (!ids.has(t.rule_id)) out.push(t.rule_id);
    else if (!t.reason.trim()) out.push(t.rule_id);
  }
  return out;
}

/** Frameworks the rules name, with how many rules name each (for the filter). */
export function frameworks(p: Profile): [string, number][] {
  const n = new Map<string, number>();
  for (const r of p.rules) for (const f of new Set((r.references ?? []).map((x) => x.framework))) n.set(f, (n.get(f) ?? 0) + 1);
  return [...n.entries()].sort((a, b) => a[0].localeCompare(b[0]));
}

export interface RuleFilter {
  q: string;
  severity: string;
  framework: string;
  state: "" | "on" | "off" | "changed";
}

/** The rules a filter keeps, in profile order. */
export function filterRules(p: Profile, f: RuleFilter): Rule[] {
  const words = f.q.toLowerCase().split(/\s+/).filter(Boolean);
  return p.rules.filter((r) => {
    if (f.severity && (r.severity ?? "medium") !== f.severity) return false;
    if (f.framework && !(r.references ?? []).some((x) => x.framework === f.framework)) return false;
    const t = tailoringOf(p, r.id);
    if (f.state === "on" && t?.enabled === false) return false;
    if (f.state === "off" && t?.enabled !== false) return false;
    if (f.state === "changed" && !t) return false;
    if (!words.length) return true;
    const text = [r.id, r.title, r.reference ?? "", describeCheck(r.check), ...((r.check.expect as Expect | undefined)?.values ?? []), ...(r.references ?? []).map((x) => `${x.framework} ${x.id}`)].join(" ").toLowerCase();
    return words.every((w) => text.includes(w));
  });
}

/** Parse what an admin typed as a new expected value, keeping the rule's comparison. */
export function retypedExpect(old: Expect | undefined, typed: string): Expect | null {
  const s = typed.trim();
  // Nobody is a list too: a user right given to no account.
  if (old?.op === "set_equals" && !s) return { op: "set_equals", values: [] };
  if (!old || !s) return null;
  const n = Number(s);
  const num = s !== "" && Number.isInteger(n);
  switch (old.op) {
    case "at_least":
    case "at_most":
      return num ? { op: old.op, value: n } : null;
    case "equals":
    case "not_equals":
      return { op: old.op, value: typeof old.value === "number" && num ? n : s };
    case "between": {
      const m = s.match(/^(-?\d+)\s*[-–,]\s*(-?\d+)$/);
      return m ? { op: "between", min: Number(m[1]), max: Number(m[2]) } : null;
    }
    case "one_of":
    case "set_equals":
      return { op: old.op, values: s.split(",").map((x) => x.trim()).filter(Boolean) };
    case "contains":
      return { op: "contains", text: s };
    case "matches":
      return { op: "matches", pattern: s };
    default:
      return null;
  }
}

/** The typed form of an expectation's value, for the edit box. */
export function expectText(e: Expect | undefined): string {
  if (!e) return "";
  switch (e.op) {
    case "between":
      return `${e.min}-${e.max}`;
    case "one_of":
    case "set_equals":
      return (e.values ?? []).join(", ");
    case "contains":
      return e.text ?? "";
    case "matches":
      return e.pattern ?? "";
    default:
      return e.value === undefined ? "" : String(e.value);
  }
}
