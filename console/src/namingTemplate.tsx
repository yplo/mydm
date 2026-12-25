// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The template of a device naming rule (x-editor "naming_template" in mdm.device_naming@1, and the
// default rule on the Device naming page): the text with its placeholders, example names while
// typing, and suggested templates with example names each. The names come from the server.
import { useEffect, useRef, useState } from "react";
import { Check, Plus } from "lucide-react";
import { api } from "./api";
import { t } from "./i18n";
import { Note, PlatformIcon } from "./ui";

export interface Example {
  platform: string;
  name: string;
  hostname?: string | null;
  hostname_shortened?: boolean;
}

export interface Suggestion {
  id: string;
  name: string;
  template: string;
  examples: Example[];
}

/** `text` with `piece` put where the cursor is, and where the cursor goes. */
export function insertAt(text: string, piece: string, at: number): [string, number] {
  return [text.slice(0, at) + piece + text.slice(at), at + piece.length];
}

export function presetLabel(id: string, name: string): string {
  switch (id) {
    case "user-model":
      return t("User and model");
    case "username-model":
      return t("Username and model");
    case "initials-model":
      return t("Initials and model");
    case "org-dept-serial":
      return t("Organization, department and serial number");
    case "team-initials-model":
      return t("Team, initials and model");
    case "initials-model-upper":
      return t("Initials and model, upper case");
    case "initials-model-lower":
      return t("Initials and model, lower case");
    case "initials-maker-model-lower":
      return t("Initials, maker and short model, lower case");
    case "model-serial-upper":
      return t("Model and serial number, upper case");
    case "model-serial-lower":
      return t("Model and serial number, lower case");
    case "initials-serial":
      return t("Initials and serial number");
    case "user-platform":
      return t("User and platform");
    case "model-serial":
      return t("Model and serial number");
    case "platform-serial":
      return t("Platform and serial number");
    case "department-number":
      return t("Department and number");
    case "group-number":
      return t("Group and number");
    case "asset":
      return t("Asset tag");
    default:
      return name;
  }
}

export function fieldLabel(f: string): string {
  switch (f) {
    case "user":
      return t("User");
    case "org":
      return t("Organization (short)");
    case "organization":
      return t("Organization");
    case "dept":
      return t("Department (short)");
    case "team":
      return t("Device group (short)");
    case "initials":
      return t("Initials");
    case "username":
      return t("Username");
    case "department":
      return t("Department");
    case "model":
      return t("Model");
    case "manufacturer":
      return t("Manufacturer");
    case "maker":
      return t("Maker (short)");
    case "shortmodel":
      return t("Model (short)");
    case "serial":
      return t("Serial number");
    case "asset":
      return t("Asset tag");
    case "platform":
      return t("Platform");
    case "group":
      return t("Device group");
    case "hostname":
      return t("Name on the device");
    case "n":
      return t("Number");
    default:
      return f;
  }
}

/** The example names, one line per device; host names only where the rule can change them. */
function Examples({ items, host }: { items: Example[]; host: boolean }) {
  return (
    <>
      {items.map((e) => (
        <div key={e.platform}>
          <PlatformIcon platform={e.platform} /> {e.name}
          {host && e.hostname && (
            <span className="muted small-text">
              {" "}
              · {t("Host name")}: {e.hostname}
              {e.hostname_shortened && ` (${t("shortened to 15 characters")})`}
            </span>
          )}
        </div>
      ))}
    </>
  );
}

export type LetterCase = "" | "upper" | "lower";

/** Whether a template begins with `{upper}` or `{lower}`, which count for the whole name. */
export function caseOf(template: string): LetterCase {
  const m = /^\s*\{(upper|lower)\}/.exec(template);
  return m ? (m[1] as LetterCase) : "";
}

export function withCase(template: string, c: LetterCase): string {
  const rest = template.replace(/^\s*\{(upper|lower)\}/, "");
  return c ? `{${c}}${rest}` : rest;
}

/** `host`: the host name changes too; `maybe` where another field decides that (a policy's form). */
export function NamingTemplateField({ value, onChange, host = false }: { value: string; onChange: (v: string) => void; host?: boolean | "maybe" }) {
  const [known, setKnown] = useState<{ presets: Suggestion[]; placeholders: string[] } | null>(null);
  const [read, setRead] = useState<{ of: string; items?: Example[]; host?: string | null; error?: string } | null>(null);
  const input = useRef<HTMLInputElement>(null);
  const cursor = useRef<number | null>(null);
  useEffect(() => {
    let gone = false;
    // Without the list the template can still be typed.
    api
      .get<{ presets: Suggestion[]; placeholders: string[] }>("/naming-rules")
      .then((k) => !gone && setKnown(k))
      .catch(() => {});
    return () => {
      gone = true;
    };
  }, []);
  useEffect(() => {
    if (cursor.current !== null) {
      input.current?.focus();
      input.current?.setSelectionRange(cursor.current, cursor.current);
      cursor.current = null;
    }
    if (!value.trim()) return;
    let gone = false;
    const timer = setTimeout(() => {
      api
        .post<{ items: Example[]; hostname_problem?: string | null }>("/naming-rules/example", { template: value })
        .then((r) => !gone && setRead({ of: value, items: r.items, host: r.hostname_problem }))
        .catch((e: Error) => !gone && setRead({ of: value, error: e.message }));
    }, 300);
    return () => {
      gone = true;
      clearTimeout(timer);
    };
  }, [value]);
  // Examples belong to the text they were made from.
  const now = read?.of === value ? read : null;
  return (
    <div className="field">
      <span className="label">
        {t("Template")}
        <small className="hint">{t("Text and placeholders. {serial:6} takes the last 6 characters of the serial number, {user:8} the first 8 of the name, {n:3} counts 001, 002.")}</small>
        <small className="hint">{t("{initials|pc} uses pc when nothing is known, so that the device needn't wait for a user. {hostname:once} leaves out what the name says already: lyp-{hostname:once} doesn't become lyp-lyp-pc1.")}</small>
        <small className="hint">{t("Prefer initials: a full name shows everybody who sees the device who uses it. Choose your own short forms under Settings → Branding → Short names.")}</small>
      </span>
      <div className="field-body">
        <input ref={input} aria-label={t("Template")} maxLength={200} value={value} onChange={(e) => onChange(e.target.value)} />
        <div className="buttons">
          {known?.placeholders.map((f) => (
            <button
              key={f}
              type="button"
              onClick={() => {
                const [text, at] = insertAt(value, `{${f}}`, input.current?.selectionStart ?? value.length);
                cursor.current = at;
                onChange(text);
              }}
            >
              <Plus aria-hidden="true" />
              {fieldLabel(f)}
            </button>
          ))}
        </div>
        <label>
          {t("Letters")}{" "}
          <select value={caseOf(value)} onChange={(e) => onChange(withCase(value, e.target.value as LetterCase))}>
            <option value="">{t("As they are")}</option>
            <option value="upper">{t("UPPER CASE")}</option>
            <option value="lower">{t("lower case")}</option>
          </select>
        </label>
        {now?.error && <Note tone="bad">{now.error}</Note>}
        {host === true && now?.host && <Note tone="bad">{now.host}</Note>}
        {host === "maybe" && now?.host && <Note tone="info">{t("Only if host names change too: {problem}", { problem: now.host })}</Note>}
        {!!now?.items?.length && (
          <div>
            <strong>{t("Example names")}</strong>
            <Examples items={now.items} host={!!host} />
          </div>
        )}
        {!!known?.presets.length && (
          <details open>
            <summary>{t("Suggested templates")}</summary>
            <table>
              <thead>
                <tr>
                  <th>{t("Template")}</th>
                  <th>{t("Example names")}</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {known.presets.map((p) => (
                  <tr key={p.id}>
                    <td>
                      {presetLabel(p.id, p.name)}
                      <div>
                        <code>{p.template}</code>
                      </div>
                    </td>
                    <td>
                      <Examples items={p.examples ?? []} host={!!host} />
                    </td>
                    <td>
                      <button type="button" disabled={p.template === value} onClick={() => onChange(p.template)}>
                        <Check aria-hidden="true" />
                        {p.template === value ? t("In use") : t("Use")}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </details>
        )}
      </div>
    </div>
  );
}
