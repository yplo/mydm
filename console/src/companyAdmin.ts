// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The local administrator named after the company (docs/design/company-admin-and-default-sign-in.md):
// its account name made from the organization's name, as mdm_core::company_admin does it (both are
// tested against schema/test-vectors/company-admin.json), and what is wrong with a typed one.
import { t } from "./i18n";

export const FALLBACK_NAME = "mydm-admin"; // i18n-ignore
export const MAX_NAME = 20;
const ENDING = "-admin";

/** Latin letters with an accent, and the letters they become. */
const FOLD: [string, string][] = [
  ["àáâãäåāăą", "a"],
  ["çćĉċč", "c"],
  ["ďđð", "d"],
  ["èéêëēĕėęě", "e"],
  ["ĝğġģ", "g"],
  ["ĥħ", "h"],
  ["ìíîïĩīĭįı", "i"],
  ["ĵ", "j"],
  ["ķ", "k"],
  ["ĺļľŀł", "l"],
  ["ñńņň", "n"],
  ["òóôõöøōŏő", "o"],
  ["ŕŗř", "r"],
  ["śŝşšș", "s"],
  ["ţťŧț", "t"],
  ["ùúûüũūŭůűų", "u"],
  ["ŵ", "w"],
  ["ýÿŷ", "y"],
  ["źżž", "z"],
  ["ß", "ss"],
  ["æ", "ae"],
  ["œ", "oe"],
  ["þ", "th"],
];

/** The administrator's account name for an organization; `reserved`: names it can't be. */
export function accountName(organization: string, reserved: string[] = []): string {
  let s = "";
  for (const c of organization.toLowerCase()) {
    const fold = FOLD.find(([from]) => from.includes(c));
    if (/[a-z0-9]/.test(c)) s += c;
    else if (fold) s += fold[1];
    else if (s && !s.endsWith("-")) s += "-";
  }
  if (/^[0-9]/.test(s)) s = `co-${s}`;
  s = s.slice(0, MAX_NAME - ENDING.length).replace(/-+$/, "");
  const name = s + ENDING;
  return !s || reserved.includes(name) ? FALLBACK_NAME : name;
}

/** Why a name can't be the administrator's ([] when it can). */
export function nameProblems(name: string, reserved: string[] = []): string[] {
  if (!/^[a-z][a-z0-9_-]{0,19}$/.test(name)) return [t("The account name needs a letter first, then only lower-case letters, digits, - and _, at most {n} in all", { n: MAX_NAME })];
  if (reserved.includes(name)) return [t("{name} is a built-in account: choose another name", { name })];
  return [];
}
