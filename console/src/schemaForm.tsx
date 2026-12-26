// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Forms generated from setting JSON Schemas (README phase 2: "policy forms from schemas"). The same
// schema files the server validates against arrive through GET /api/v1/setting-types, so a new
// setting type gets a form with no console change. Anything the generator can't render is edited as
// JSON.

import { AppListPicker } from "./appControl";
import type { JsonSchema } from "./api";
import { DurationInput, formatDuration, isTimeUnit } from "./duration";
import { AdmxEditor } from "./admx";
import { IconSetPicker } from "./iconSets";
import { ImageField } from "./imageField";
import { CertificateField } from "./certificateField";
import { isRoot, withCertificate, withImported } from "./certificateFile";
import { CertificateImport } from "./certificateImport";
import { NamingTemplateField } from "./namingTemplate";
import { FileField } from "./fileField";
import { WebAppPicker } from "./webApps";
import { ScriptPicker } from "./scripts";
import { ComplianceProfileEditor } from "./complianceProfileEditor";

import { createContext, useContext } from "react";
import { t, tj } from "./i18n";
import { InnerLink } from "./ui";
import { MultiPicker } from "./picker";
import { isPickSource, KnownMultiPicker, KnownPicker } from "./knownPicker";
type Json = null | boolean | number | string | Json[] | { [k: string]: Json };

function typeOf(s: JsonSchema): string | undefined {
  return Array.isArray(s.type) ? s.type[0] : s.type;
}

/** Starting value for a schema: defaults where given, required fields filled, the rest left out. */
export function initialValue(s: JsonSchema): Json {
  if (s.const !== undefined) return s.const as Json;
  if (s.default !== undefined) return s.default as Json;
  switch (typeOf(s)) {
    case "object": {
      const out: { [k: string]: Json } = {};
      for (const k of s.required ?? []) {
        const p = s.properties?.[k];
        if (p) out[k] = initialValue(p);
      }
      return out;
    }
    case "array":
      return [];
    case "boolean":
      return false;
    case "integer":
    case "number":
      return s.minimum ?? 0;
    case "string":
      return s.enum ? (s.enum[0] as string) : "";
    default:
      return null;
  }
}

/** Drop empty strings and empty objects the user never filled, so "unset" stays unset. */
export function prune(v: Json, s: JsonSchema): Json | undefined {
  const ty = typeOf(s);
  if (ty === "object" && v && typeof v === "object" && !Array.isArray(v)) {
    const out: { [k: string]: Json } = {};
    for (const [k, val] of Object.entries(v)) {
      const sub = s.properties?.[k] ?? {};
      const p = prune(val, sub);
      if (p !== undefined || s.required?.includes(k)) out[k] = p === undefined ? val : p;
    }
    return Object.keys(out).length === 0 && !s.required?.length ? undefined : out;
  }
  if (ty === "string" && v === "") return undefined;
  return v;
}

/** The catalog app the setting being edited names in `mdm.app_id` (null: none). Fields marked
 * `x-from-app` then show what the app gives them, read-only (docs/design/app-lifecycle-and-internal-app-store.md,
 * "App details"). */
export const FromApp = createContext<string | null>(null);

/** The catalog app a setting value names, if any. */
export function appIdOf(v: unknown): string | null {
  const id = (v as { mdm?: { app_id?: unknown } } | null)?.mdm?.app_id;
  return typeof id === "string" && /^[0-9a-f-]{36}$/i.test(id) ? id : null;
}

/** A value shown as it is: lists joined, nothing as a dash. */
function shown(v: Json | undefined): string {
  if (v === undefined || v === null || v === "") return "—";
  if (Array.isArray(v)) return v.length ? v.join(", ") : "—";
  return typeof v === "object" ? JSON.stringify(v) : String(v);
}

interface FieldProps {
  name: string;
  schema: JsonSchema;
  value: Json | undefined;
  onChange: (v: Json | undefined) => void;
  required?: boolean;
}

/** `passwordMinimumLength` -> "Password minimum length" when a schema has no title. */
export function humanize(name: string): string {
  const words = name
    .replace(/[_.]+/g, " ")
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .toLowerCase()
    .trim();
  return words.charAt(0).toUpperCase() + words.slice(1);
}

/** Plain-language label for an enum value. */
export function enumLabel(schema: JsonSchema, v: unknown): string {
  return schema["x-enum-descriptions"]?.[String(v)] ?? humanize(String(v));
}

function hint(schema: JsonSchema): string | undefined {
  const parts: string[] = [];
  if (schema.description) parts.push(schema.description);
  const ty = typeOf(schema);
  const unit = isTimeUnit(schema["x-unit"]) ? schema["x-unit"] : undefined;
  const show = (n: number) => (unit ? formatDuration(n, unit) : String(n));
  if ((ty === "integer" || ty === "number") && (schema.minimum !== undefined || schema.maximum !== undefined)) {
    parts.push(t("Allowed: {v1} to {v2}.", { v1: schema.minimum !== undefined ? show(schema.minimum) : "…", v2: schema.maximum !== undefined ? show(schema.maximum) : "…" }));
  }
  if (schema.default !== undefined && typeof schema.default !== "object")
    parts.push(t("Default: {v1}.", { v1: typeof schema.default === "number" ? show(schema.default) : String(schema.default) }));
  return parts.length ? parts.join(" ") : undefined;
}

/** "Rules" -> "Rule" for one item of a list, unless the item schema has its own title. */
function itemTitle(item: JsonSchema, listTitle: string): string {
  if (item.title) return item.title;
  return listTitle.replace(/ies$/, "y").replace(/sses$/, "ss").replace(/([^s])s$/, "$1");
}

export function SchemaField({ name, schema, value, onChange, required }: FieldProps) {
  const fromApp = useContext(FromApp);
  const ty = typeOf(schema);
  const help = hint(schema);
  const label = (
    <span className="label">
      {schema.title ?? humanize(name)}
      {required ? " *" : ""}
      {help && <small className="hint">{help}</small>}
    </span>
  );
  if (schema.const !== undefined) return null;
  // Filled in by the server at publish (app control entries, training start): not edited here.
  if (schema.readOnly) return null;
  // Details and package fields of a catalog app: they belong to the app and are filled at publish.
  if (schema["x-from-app"] && fromApp) {
    return (
      <div className="field">
        <span className="label">
          {schema.title ?? humanize(name)}
          <small className="hint">{tj("From the app: change it on {page}.", { page: <InnerLink href={`#/app/${fromApp}`}>{t("the app's page")}</InnerLink> })}</small>
        </span>
        <span className={/sha256|signing/i.test(name) ? "mono small-text" : undefined}>{shown(value)}</span>
      </div>
    );
  }
  // Settings with an editor of their own (Administrative Templates: a searchable policy picker).
  if (schema["x-editor"] === "admx") return <AdmxEditor value={value} onChange={onChange} />;
  // App control: which app lists the setting uses.
  if (schema["x-editor"] === "app_lists")
    return <AppListPicker value={value} onChange={(v) => onChange(v as Json)} platforms={schema["x-list-platforms"] ?? ["windows", "linux", "android"]} />;
  // Branding images: upload or create one; the value is {sha256, size, name}.
  // Web apps: which catalogue entry the setting installs.
  // Compliance profiles: the rules as a table with tailoring (turn off, change a value, with a reason).
  if (schema["x-editor"] === "compliance_profile") return <ComplianceProfileEditor value={value} onChange={onChange} />;
  // Scripts: which approved library script the setting runs (the server fills in its hash and size).
  if (schema["x-editor"] === "script") return <ScriptPicker value={value} onChange={(v) => onChange(v as unknown as Json)} />;
  if (schema["x-editor"] === "web_app") return <WebAppPicker value={value} onChange={(v) => onChange(v)} />;
  // CA certificates: a file or pasted text; the name comes from the certificate.
  if (schema["x-editor"] === "naming_template") return <NamingTemplateField value={typeof value === "string" ? value : ""} onChange={(v) => onChange(v)} host="maybe" />;
  if (schema["x-editor"] === "certificate") return <CertificateField schema={schema} value={value} onChange={onChange} required={required} />;
  if (schema["x-editor"] === "file") return <FileField name={name} schema={schema} value={value} onChange={onChange} required={required} />;
  if (schema["x-editor"] === "image") return <ImageField name={name} schema={schema} value={value} onChange={onChange} required={required} />;
  // The App Store's icon set: cards with sample icons.
  if (schema["x-editor"] === "icon_set") return <IconSetPicker label={label} schema={schema} value={value} onChange={(v) => onChange(v)} />;
  if (ty === "object" && schema.properties) {
    const obj = (value && typeof value === "object" && !Array.isArray(value) ? value : {}) as { [k: string]: Json };
    return (
      <fieldset>
        <legend>{schema.title ?? humanize(name)}</legend>
        {schema.description && !schema["x-impact"] && <p className="hint">{schema.description}</p>}
        {Object.entries(schema.properties).map(([k, sub]) => sub["x-editor"] === "certificate" ? (
          <CertificateField
            key={k}
            schema={sub}
            value={obj[k]}
            required={schema.required?.includes(k)}
            asRoot={isRoot(obj)}
            onImport={(f) => onChange(schema.properties?.store ? withImported(obj, k, f) : withCertificate(obj, k, f.x509))}
            onChange={(v) => onChange(withCertificate(obj, k, v))}
          />
        ) : (
          <SchemaField
            key={k}
            name={k}
            schema={sub}
            value={obj[k]}
            required={schema.required?.includes(k)}
            onChange={(v) => {
              const next = { ...obj };
              if (v === undefined) delete next[k];
              else next[k] = v;
              onChange(next);
            }}
          />
        ))}
      </fieldset>
    );
  }
  // A plain yes: nothing to leave unmanaged, so a tick box instead of the three choices below.
  if (schema["x-editor"] === "tick")
    return (
      <label className="field">
        {label}
        <span>
          <input type="checkbox" checked={value === true} onChange={(e) => onChange(e.target.checked ? true : undefined)} />
        </span>
      </label>
    );
  if (ty === "boolean") {
    // Tri-state: unset leaves the setting unmanaged (AMAPI semantics), so offer "not set".
    const v = value === undefined ? "" : String(value);
    return (
      <label className="field">
        {label}
        <select value={v} onChange={(e) => onChange(e.target.value === "" ? undefined : e.target.value === "true")}>
          <option value="">{t("Not managed (leave as it is)")}</option>
          <option value="true">{t("Yes")}</option>
          <option value="false">{t("No")}</option>
        </select>
      </label>
    );
  }
  if (schema.enum && ty === "string") {
    return (
      <label className="field">
        {label}
        <select value={(value as string) ?? ""} onChange={(e) => onChange(e.target.value === "" ? undefined : e.target.value)}>
          {!required && <option value="">{t("Not managed (leave as it is)")}</option>}
          {schema.enum.map((o) => (
            <option key={String(o)} value={String(o)}>
              {enumLabel(schema, o)}
            </option>
          ))}
        </select>
      </label>
    );
  }
  if ((ty === "integer" || ty === "number") && isTimeUnit(schema["x-unit"])) {
    return (
      <label className="field">
        {label}
        <DurationInput
          base={schema["x-unit"]}
          min={schema.minimum}
          max={schema.maximum}
          placeholder={schema.default !== undefined ? String(schema.default) : t("not managed")}
          value={typeof value === "number" ? value : undefined}
          onChange={onChange}
        />
      </label>
    );
  }
  if (ty === "integer" || ty === "number") {
    return (
      <label className="field">
        {label}
        <input
          type="number"
          min={schema.minimum}
          max={schema.maximum}
          placeholder={schema.default !== undefined ? String(schema.default) : "not managed"}
          value={value === undefined || value === null ? "" : String(value)}
          onChange={(e) => onChange(e.target.value === "" ? undefined : Number(e.target.value))}
        />
      </label>
    );
  }
  if (ty === "array" && schema.items?.enum) {
    const arr = (Array.isArray(value) ? value : []) as string[];
    const names = { ...schema.items, "x-enum-descriptions": schema["x-enum-descriptions"] ?? schema.items["x-enum-descriptions"] };
    return (
      <label className="field">
        {label}
        <MultiPicker choices={schema.items.enum.map((o) => ({ value: String(o), label: enumLabel(names, o) }))} value={arr} onChange={onChange} />
      </label>
    );
  }
  if (isPickSource(schema["x-pick"]) && (ty === "string" || ty === "array")) {
    return (
      <label className="field">
        {label}
        {ty === "array" ? (
          <KnownMultiPicker source={schema["x-pick"]} value={(Array.isArray(value) ? value : []) as string[]} onChange={onChange} />
        ) : (
          <KnownPicker source={schema["x-pick"]} none={required ? undefined : t("Not managed (leave as it is)")} value={(value as string) ?? ""} onChange={(v) => onChange(v === "" ? undefined : v)} />
        )}
      </label>
    );
  }
  if (ty === "array" && typeOf(schema.items ?? {}) === "string") {
    const arr = (Array.isArray(value) ? value : []) as string[];
    return (
      <label className="field">
        {label}
        <input
          value={arr.join(", ")}
          placeholder={t("comma-separated")}
          onChange={(e) => onChange(e.target.value.split(",").map((x) => x.trim()).filter(Boolean))}
        />
      </label>
    );
  }
  if (ty === "string" && (schema.maxLength ?? 0) > 4096) {
    // Long free text (e.g. firewall rules): several lines.
    return (
      <label className="field">
        {label}
        <textarea rows={8} spellCheck={false} value={(value as string) ?? ""} onChange={(e) => onChange(e.target.value === "" ? undefined : e.target.value)} />
      </label>
    );
  }
  if (ty === "string") {
    const secret = /pass|secret|key/i.test(name);
    return (
      <label className="field">
        {label}
        <input
          type={secret ? "password" : "text"}
          pattern={schema.pattern}
          value={(value as string) ?? ""}
          onChange={(e) => onChange(e.target.value === "" ? undefined : e.target.value)}
        />
      </label>
    );
  }
  // Name/value pairs (e.g. kernel parameters): an object with only additionalProperties.
  if (ty === "object" && !schema.properties && schema.additionalProperties && typeof schema.additionalProperties === "object") {
    const obj = (value && typeof value === "object" && !Array.isArray(value) ? value : {}) as { [k: string]: Json };
    const rows = Object.entries(obj);
    const set = (entries: [string, Json][]) => onChange(Object.fromEntries(entries));
    return (
      <div className="field">
        {label}
        <div className="field-body">
        <table className="kv">
          <tbody>
            {rows.map(([k, v], i) => (
              <tr key={i}>
                <td>
                  <input value={k} placeholder={t("name")} onChange={(e) => set(rows.map((r, j) => (j === i ? [e.target.value, r[1]] : r)))} />
                </td>
                <td>
                  <input value={String(v ?? "")} placeholder={t("value")} onChange={(e) => set(rows.map((r, j) => (j === i ? [r[0], e.target.value] : r)))} />
                </td>
                <td>
                  <button onClick={() => set(rows.filter((_, j) => j !== i))}>{t("Remove")}</button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        <button onClick={() => set([...rows, ["", ""]])}>{t("Add")}</button>
        </div>
      </div>
    );
  }
  // Lists of objects (e.g. registry values): one small form per item.
  if (ty === "array" && schema.items && typeOf(schema.items) === "object" && schema.items.properties) {
    const arr = (Array.isArray(value) ? value : []) as Json[];
    const item = schema.items;
    // CA certificates: a file can add several at once, in place of entries still empty.
    const certs = item.properties?.x509?.["x-editor"] === "certificate" ? (arr as { [k: string]: Json }[]).filter((c) => c.x509) : null;
    return (
      <div className="field field-list">
        {label}
        <div className="field-body">
          {arr.length === 0 && <span className="muted">{t("None yet.")}</span>}
          {arr.map((v, i) => (
            <div key={i} className="list-item">
              <SchemaField name={`${i + 1}`} schema={{ ...item, title: `${itemTitle(item, schema.title ?? humanize(name))} ${i + 1}` }} value={v} onChange={(nv) => onChange(arr.map((x, j) => (j === i ? (nv ?? {}) : x)))} />
              <button onClick={() => onChange(arr.filter((_, j) => j !== i))}>{t("Remove")}</button>
            </div>
          ))}
          <button onClick={() => onChange([...arr, initialValue(item)])}>{t("Add")}</button>
          {certs && (
            <CertificateImport
              have={certs.map((c) => String(c.x509))}
              room={(schema.maxItems ?? Infinity) - certs.length}
              onAdd={(found) => onChange([...certs, ...found.map((f) => withImported(initialValue(item) as { [k: string]: Json }, "x509", f))])}
            />
          )}
        </div>
      </div>
    );
  }
  // Fallback: raw JSON for shapes the generator doesn't know (e.g. free-form managedConfiguration).
  return <JsonField name={name} value={value} onChange={onChange} />;
}

function JsonField({ name, value, onChange }: { name: string; value: Json | undefined; onChange: (v: Json | undefined) => void }) {
  return (
    <label className="field">
      <span className="label">{name} {t("(JSON)")}</span>
      <textarea
        rows={3}
        defaultValue={value === undefined ? "" : JSON.stringify(value, null, 2)}
        onBlur={(e) => {
          if (e.target.value.trim() === "") return onChange(undefined);
          try {
            onChange(JSON.parse(e.target.value));
            e.target.classList.remove("bad");
          } catch {
            e.target.classList.add("bad");
          }
        }}
      />
    </label>
  );
}

export type { Json };
