// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Console translations (PLAN.md "Languages and translations").
//
// Strings are written in English in the source and wrapped in t("…"); the English text is the key, so
// an untranslated string simply shows in English. Catalogs live in src/locales/<tag>.json as
// { "English text": "translation" }; `npm test` checks that every t("…") literal in src/ has an entry in
// every catalog (i18n.test.ts), so a new string can't ship untranslated by accident.
//
// Placeholders: t("Deleted {n} devices", { n: 3 }). Plurals: tn(n, "{n} device", "{n} devices"); the
// catalog holds the plural forms of the target language under the singular key as an array, ordered
// as Intl.PluralRules names them (["one", "other"] for German, ["other"] for Chinese...).
//
// Which language: the user's choice (saved in this browser and on their console account through
// PUT /api/v1/me/preferences), otherwise the browser's (system) language when we have it, otherwise
// English. Switching language reloads the page, so module-level labels pick it up too.

import { createElement, Fragment, type ReactNode } from "react";
import de from "./locales/de.json";
import en_GB from "./locales/en-GB.json";
import en_SG from "./locales/en-SG.json";
import zh_CN from "./locales/zh-CN.json";
import zh_TW from "./locales/zh-TW.json";
import ja from "./locales/ja.json";
import ko from "./locales/ko.json";
import ms from "./locales/ms.json";
import id from "./locales/id.json";

type Catalog = Record<string, string | string[]>;
/** Values for {placeholders}; null and undefined show as an empty string. */
type Vars = Record<string, string | number | null | undefined>;

/** Languages the console ships, in the order the picker shows them. `name` is in the language itself. */
export const LANGUAGES: { tag: string; name: string }[] = [
  { tag: "en", name: "English (US)" },
  { tag: "en-GB", name: "English (UK)" },
  { tag: "en-SG", name: "English (Singapore)" },
  { tag: "zh-CN", name: "简体中文" },
  { tag: "zh-TW", name: "繁體中文" },
  { tag: "ja", name: "日本語" },
  { tag: "ko", name: "한국어" },
  { tag: "ms", name: "Bahasa Melayu" },
  { tag: "id", name: "Bahasa Indonesia" },
  { tag: "de", name: "Deutsch" },
];

const CATALOGS: Record<string, Catalog> = {
  en: {},
  "en-GB": en_GB as Catalog,
  "en-SG": en_SG as Catalog,
  "zh-CN": zh_CN as Catalog,
  "zh-TW": zh_TW as Catalog,
  ja: ja as Catalog,
  ko: ko as Catalog,
  ms: ms as Catalog,
  id: id as Catalog,
  de: de as Catalog,
};

/**
 * Overlay catalogs: English variants hold only the strings that differ from US English (spelling,
 * words), and fall back along this chain, then to the source text.
 */
export const PARENTS: Record<string, string[]> = { "en-GB": [], "en-SG": ["en-GB"] };

const STORE_KEY = "mydm.locale";

/**
 * The language the console ships for one BCP 47 tag, or null. Same rules as mdm_ui_core::i18n::matched
 * and Android's Lang.matched: Chinese by script (Hant) or region (TW, HK, MO) to Traditional, else
 * Simplified; English in the UK, Ireland, Australia and New Zealand to en-GB, Singapore and Malaysia to
 * en-SG, else US; "in" is the old code for Indonesian.
 */
export function matchLanguage(raw: string): string | null {
  const parts = raw.split(/[.@]/)[0].replace(/_/g, "-").toLowerCase().split("-").filter(Boolean);
  const lang = parts[0] ?? "";
  const rest = parts.slice(1);
  switch (lang) {
    case "zh":
      return rest.includes("hant") || rest.some((p) => ["tw", "hk", "mo"].includes(p)) ? "zh-TW" : "zh-CN";
    case "en":
      if (rest.some((p) => ["gb", "uk", "ie", "au", "nz"].includes(p))) return "en-GB";
      if (rest.some((p) => ["sg", "my"].includes(p))) return "en-SG";
      return "en";
    case "in":
      return "id";
    default:
      return CATALOGS[lang] ? lang : null;
  }
}

/** Best supported language for a list of BCP 47 tags (most preferred first), or `fallback`. */
export function pickLanguage(wanted: readonly string[], fallback = "en"): string {
  for (const w of wanted) {
    const m = matchLanguage(w);
    if (m) return m;
  }
  return fallback;
}

/** The catalog entry for a key in the current language, following the overlay chain. */
function lookup(key: string): string | string[] | undefined {
  for (const tag of [current, ...(PARENTS[current] ?? [])]) {
    const hit = CATALOGS[tag]?.[key];
    if ((typeof hit === "string" && hit) || (Array.isArray(hit) && hit.length && hit.every(Boolean))) return hit;
  }
  return undefined;
}

const DEFAULT_KEY = "mydm.locale.default";

/** The server-wide default (setting locale.default), as last seen from GET /api/v1/auth/branding. */
function serverDefault(): string {
  try {
    return pickLanguage([localStorage.getItem(DEFAULT_KEY) ?? ""]);
  } catch {
    return "en";
  }
}

/**
 * Which language to show: the user's choice, else the system (browser) language when the console has
 * it, else the server-wide default, else English.
 */
export function resolveLanguage(choice: string, system: readonly string[], fallback: string): string {
  return choice ? pickLanguage([choice], pickLanguage(system, fallback)) : pickLanguage(system, fallback);
}

/** The saved choice: a language tag, or "" for "follow the system language". */
export function savedChoice(): string {
  try {
    return localStorage.getItem(STORE_KEY) ?? "";
  } catch {
    return "";
  }
}

function systemLanguages(): readonly string[] {
  if (typeof navigator === "undefined") return [];
  return navigator.languages?.length ? navigator.languages : navigator.language ? [navigator.language] : [];
}

let current = resolveLanguage(savedChoice(), systemLanguages(), serverDefault());
if (typeof document !== "undefined") document.documentElement.lang = current;

/** The language the console is shown in now. */
export function locale(): string {
  return current;
}

/** For tests: switch the language without a reload. */
export function setLocaleForTest(tag: string) {
  current = pickLanguage([tag]);
}

/**
 * Remember a choice ("" = system language) and reload when it changes what is shown. Returns true if
 * the page is reloading.
 */
export function chooseLanguage(choice: string): boolean {
  try {
    if (choice) localStorage.setItem(STORE_KEY, choice);
    else localStorage.removeItem(STORE_KEY);
  } catch {
    // Private mode: the choice lasts for this page only.
  }
  return reloadIfChanged();
}

function reloadIfChanged(): boolean {
  const next = resolveLanguage(savedChoice(), systemLanguages(), serverDefault());
  if (next !== current && typeof location !== "undefined") {
    location.reload();
    return true;
  }
  return false;
}

/** Remember the server-wide default language (from GET /api/v1/auth/branding); reloads if it changes what is shown. */
export function setServerDefault(tag: string | null | undefined): boolean {
  try {
    if (tag) localStorage.setItem(DEFAULT_KEY, tag);
    else localStorage.removeItem(DEFAULT_KEY);
  } catch {
    return false;
  }
  return reloadIfChanged();
}

/**
 * Apply the language saved on the signed-in account ("system" = follow the system language), so the
 * choice follows the person to other browsers. Nothing saved on the account keeps this browser's choice.
 * Reloads if it changes what is shown.
 */
export function applyAccountChoice(choice: string | null | undefined): boolean {
  if (!choice) return false;
  const c = choice === "system" ? "" : choice;
  if (c === savedChoice()) return false;
  return chooseLanguage(c);
}

function fill(s: string, vars?: Vars): string {
  if (!vars) return s;
  return s.replace(/\{(\w+)\}/g, (m, k: string) => {
    const v = vars[k];
    if (!(k in vars)) return m;
    if (v === null || v === undefined) return "";
    return typeof v === "number" ? v.toLocaleString(current) : v;
  });
}

/** Translate an English string. */
export function t(english: string, vars?: Vars): string {
  const hit = lookup(english);
  const s = typeof hit === "string" ? hit : Array.isArray(hit) ? hit[hit.length - 1] : english;
  return fill(s, vars);
}

/** Translate a count: English one/other forms; the catalog holds the target language's forms. */
export function tn(n: number, one: string, other: string, vars?: Vars): string {
  const all = { n, ...vars };
  const hit = lookup(one);
  if (Array.isArray(hit)) {
    const rules = new Intl.PluralRules(current);
    const order = rules.resolvedOptions().pluralCategories;
    // Catalog order follows CLDR's canonical order: zero, one, two, few, many, other.
    const canonical = ["zero", "one", "two", "few", "many", "other"].filter((c) => order.includes(c as Intl.LDMLPluralRule));
    const idx = canonical.indexOf(rules.select(n));
    return fill(hit[Math.min(Math.max(idx, 0), hit.length - 1)], all);
  }
  return fill(n === 1 ? one : other, all);
}

/** Date and time in the console's language. */
export function fmtDateTime(v: string | number | Date | null | undefined, fallback = "—"): string {
  if (v === null || v === undefined || v === "") return fallback;
  return new Date(v).toLocaleString(current);
}

export function fmtDate(v: string | number | Date | null | undefined, fallback = "—"): string {
  if (v === null || v === undefined || v === "") return fallback;
  return new Date(v).toLocaleDateString(current);
}

export function fmtTime(v: string | number | Date | null | undefined, fallback = "—"): string {
  if (v === null || v === undefined || v === "") return fallback;
  return new Date(v).toLocaleTimeString(current);
}

export function fmtNumber(n: number): string {
  return n.toLocaleString(current);
}

/**
 * Translate a sentence that holds elements (links, code, emphasis): t("Add the {setting} setting", ...)
 * with React nodes for the placeholders, so translators see the whole sentence and can move them.
 */
export function tj(english: string, nodes: Record<string, ReactNode>): ReactNode {
  const s = t(english);
  const parts: ReactNode[] = [];
  let last = 0;
  for (const m of s.matchAll(/\{(\w+)\}/g)) {
    if (!(m[1] in nodes)) continue;
    parts.push(s.slice(last, m.index), nodes[m[1]]);
    last = m.index! + m[0].length;
  }
  parts.push(s.slice(last));
  return createElement(Fragment, null, ...parts);
}
