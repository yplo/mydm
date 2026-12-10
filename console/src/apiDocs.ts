// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// Reads the server's OpenAPI document (/api/v1/openapi.json) for the API documentation page
// (apiDocsView.tsx; docs/design/rest-api-and-webhooks.md, "Spec"): operations by area, search, the
// fields of a schema as rows, and an example call. Only what scripts/openapi_schemas.py writes is
// handled; anything else shows as "any".

export interface Schema {
  $ref?: string;
  type?: string | string[];
  format?: string;
  description?: string;
  enum?: unknown[];
  const?: unknown;
  properties?: Record<string, Schema>;
  required?: string[];
  items?: Schema;
  prefixItems?: Schema[];
  additionalProperties?: Schema;
  anyOf?: Schema[];
  allOf?: Schema[];
}
export interface Parameter {
  name: string;
  in: string;
  required?: boolean;
  description?: string;
  schema?: Schema;
}
type Content = Record<string, { schema?: Schema }>;
export interface Operation {
  operationId: string;
  summary?: string;
  tags?: string[];
  parameters?: Parameter[];
  requestBody?: { required?: boolean; content: Content };
  responses: Record<string, { description: string; content?: Content }>;
  "x-mydm-permission"?: string;
}
export interface ApiDoc {
  info: { version: string };
  paths: Record<string, Record<string, Operation>>;
  components: { schemas: Record<string, Schema> };
}

export interface Call extends Operation {
  method: string;
  path: string;
}

const METHODS = ["get", "post", "put", "patch", "delete", "head"];

/** Every operation, grouped by area (the first path segment after /api/v1), in path order. */
export function areas(doc: ApiDoc): { name: string; calls: Call[] }[] {
  const out = new Map<string, Call[]>();
  for (const [path, item] of Object.entries(doc.paths))
    for (const method of METHODS) {
      const op = item[method];
      if (!op) continue;
      const name = (op.tags?.[0] ?? path).split("/").pop() ?? path;
      out.set(name, [...(out.get(name) ?? []), { ...op, method: method.toUpperCase(), path }]);
    }
  return [...out].map(([name, calls]) => ({ name, calls })).sort((a, b) => a.name.localeCompare(b.name));
}

/** The areas with only the calls that contain every word of `q` (method, path, summary, permission). */
export function searchAreas(list: { name: string; calls: Call[] }[], q: string) {
  const words = q.toLowerCase().split(/\s+/).filter(Boolean);
  if (!words.length) return list;
  const text = (c: Call) => `${c.method} ${c.path} ${c.summary ?? ""} ${c.operationId} ${c["x-mydm-permission"] ?? ""}`.toLowerCase();
  return list.map((a) => ({ ...a, calls: a.calls.filter((c) => words.every((w) => text(c).includes(w))) })).filter((a) => a.calls.length);
}

const PREFIX = "#/components/schemas/";

/** Follow references to the schema itself. */
export function resolve(doc: ApiDoc, s: Schema | undefined): Schema {
  let cur = s ?? {};
  for (let i = 0; cur.$ref && i < 20; i++) cur = doc.components.schemas[cur.$ref.slice(PREFIX.length)] ?? {};
  return cur;
}

const isNull = (s: Schema) => s.type === "null";
const isOpen = (s: Schema) => Object.keys(s).length === 1 && (s.type === "string" || s.type === "object");

/** The kinds a value may have: `anyOf` without "or null" and without the "or a later value" case. */
function kinds(s: Schema): Schema[] {
  const all = (s.anyOf ?? []).filter((k) => !isNull(k));
  return all.length > 1 ? all.filter((k) => !isOpen(k)) : all;
}

/** Whether `null` is allowed. */
export function nullable(s: Schema): boolean {
  return (Array.isArray(s.type) && s.type.includes("null")) || (s.anyOf ?? []).some(isNull);
}

/** A short name for a type, e.g. "string (uuid)", "list of objects". API words, not translated. */
export function typeName(doc: ApiDoc, schema: Schema | undefined, depth = 0): string {
  const s = resolve(doc, schema);
  if (depth > 6) return "any";
  if (s.const !== undefined) return JSON.stringify(s.const);
  if (s.anyOf) {
    const names = [...new Set(kinds(s).map((k) => typeName(doc, k, depth + 1)))];
    return names.join(" or ") || "any";
  }
  if (s.allOf || s.properties) return "object";
  const type = Array.isArray(s.type) ? s.type.find((x) => x !== "null") : s.type;
  if (type === "array") {
    const item = s.items ? typeName(doc, s.items, depth + 1) : "any";
    return `list of ${item}`;
  }
  if (type === "object" && s.additionalProperties) return `map of ${typeName(doc, s.additionalProperties, depth + 1)}`;
  if (!type) return "any";
  return s.format ? `${type} (${s.format})` : type;
}

/** The values a string may have, when the schema lists them. */
export function values(doc: ApiDoc, schema: Schema | undefined): string[] {
  const s = resolve(doc, schema);
  if (s.enum) return s.enum.map(String);
  if (s.anyOf) return kinds(s).flatMap((k) => values(doc, k));
  return s.items ? values(doc, s.items) : [];
}

export interface Field {
  name: string;
  type: string;
  required: boolean;
  nullable: boolean;
  description?: string;
  values: string[];
  schema: Schema;
}

/** The fields of an object, of a list's items, of a map's values, or of every kind a value may have. */
export function fields(doc: ApiDoc, schema: Schema | undefined, depth = 0): Field[] {
  const s = resolve(doc, schema);
  if (depth > 6) return [];
  if (s.items) return fields(doc, s.items, depth + 1);
  if (s.additionalProperties && !s.properties) return fields(doc, s.additionalProperties, depth + 1);
  const out = new Map<string, Field>();
  for (const part of s.allOf ?? []) for (const f of fields(doc, part, depth + 1)) out.set(f.name, f);
  const alternatives = kinds(s);
  for (const k of alternatives)
    for (const f of fields(doc, k, depth + 1)) {
      const had = out.get(f.name);
      // The field telling the kinds apart has another fixed value in each.
      const type = had && had.type !== f.type ? `${had.type} or ${f.type}` : f.type;
      out.set(f.name, { ...f, type, required: f.required && alternatives.length === 1 });
    }
  for (const [name, p] of Object.entries(s.properties ?? {})) {
    const r = resolve(doc, p);
    out.set(name, {
      name,
      type: typeName(doc, p),
      required: s.required?.includes(name) ?? false,
      nullable: nullable(p) || nullable(r),
      description: p.description,
      values: values(doc, p),
      schema: p,
    });
  }
  return [...out.values()];
}

/** The JSON schema of a body or answer, and whether it is something else (a file). */
export function jsonSchema(content: Content | undefined): Schema | undefined {
  return content?.["application/json"]?.schema;
}

/** An example value with the required fields only. */
export function example(doc: ApiDoc, schema: Schema | undefined, depth = 0): unknown {
  const s = resolve(doc, schema);
  if (depth > 6) return null;
  if (s.const !== undefined) return s.const;
  if (s.enum) return s.enum[0];
  if (s.anyOf) return example(doc, kinds(s)[0], depth + 1);
  if (s.properties || s.allOf)
    return Object.fromEntries(
      fields(doc, s)
        .filter((f) => f.required)
        .map((f) => [f.name, f.nullable ? null : example(doc, f.schema, depth + 1)]),
    );
  const type = Array.isArray(s.type) ? s.type.find((x) => x !== "null") : s.type;
  switch (type) {
    case "string":
      return s.format === "uuid" ? "00000000-0000-0000-0000-000000000000" : s.format === "date-time" ? "2026-01-31T12:00:00Z" : "text";
    case "integer":
    case "number":
      return 1;
    case "boolean":
      return true;
    case "array":
      return [];
    default:
      return {};
  }
}

/** The call as a curl command for a POSIX shell. The token comes from the environment. */
export function curl(doc: ApiDoc, c: Call, origin: string): string {
  const query = (c.parameters ?? []).filter((p) => p.in === "query" && p.required).map((p) => `${p.name}=${String(example(doc, p.schema))}`);
  const url = `${origin}${c.path}${query.length ? `?${query.join("&")}` : ""}`;
  const parts = [`curl -X ${c.method} '${url}'`];
  if (c["x-mydm-permission"] !== "public") parts.push(`-H "Authorization: Bearer $MYDM_TOKEN"`);
  if (c.requestBody) {
    const body = jsonSchema(c.requestBody.content);
    if (body) {
      // A single quote inside a single-quoted shell string.
      const text = JSON.stringify(example(doc, body)).replace(/'/g, `'\\''`);
      parts.push(`-H 'Content-Type: application/json'`, `-d '${text}'`);
    } else parts.push(`--data-binary @file`);
  }
  return parts.join(" \\\n  ");
}
