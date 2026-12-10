// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The API documentation page's reading of the real, generated OpenAPI document.
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { areas, curl, example, fields, jsonSchema, searchAreas, typeName, values, type ApiDoc, type Call, type Schema } from "./apiDocs";

const doc = JSON.parse(readFileSync("../schema/openapi/api-v1.json", "utf8")) as ApiDoc;
const all = areas(doc);
const call = (method: string, path: string): Call => all.flatMap((a) => a.calls).find((c) => c.method === method && c.path === path)!;

describe("API documentation", () => {
  it("lists every operation once", () => {
    const n = Object.values(doc.paths).reduce((s, i) => s + Object.keys(i).length, 0);
    const calls = all.flatMap((a) => a.calls);
    expect(calls.length).toBe(n);
    expect(new Set(calls.map((c) => c.operationId)).size).toBe(n);
    expect(all.some((a) => a.name === "devices")).toBe(true);
  });

  it("finds calls by all the words typed", () => {
    const hits = searchAreas(all, "post device-groups").flatMap((a) => a.calls);
    expect(hits.some((c) => c.path === "/api/v1/device-groups")).toBe(true);
    expect(hits.every((c) => /post/i.test(`${c.method} ${c.path} ${c.summary} ${c.operationId}`))).toBe(true);
    expect(searchAreas(all, "no-such-call")).toEqual([]);
  });

  it("shows fields with their types", () => {
    const rows = fields(doc, { $ref: "#/components/schemas/db.devices.Device" });
    const by = Object.fromEntries(rows.map((f) => [f.name, f]));
    expect(by.id.type).toBe("string (uuid)");
    expect(by.hostname.nullable).toBe(true);
  });

  it("reads lists, kinds and values kept open for later", () => {
    const s = { anyOf: [{ type: "string", enum: ["a", "b"] }, { type: "string" }] };
    expect(typeName(doc, s)).toBe("string");
    expect(values(doc, s)).toEqual(["a", "b"]);
    expect(typeName(doc, { type: "array", items: s })).toBe("list of string");
    expect(typeName(doc, { anyOf: [{ type: "object", properties: {} }, { type: "null" }] })).toBe("object");
    const kinds: Schema = { anyOf: [{ type: "object", properties: { kind: { const: "x" }, n: { type: "integer" } } }, { type: "object", properties: { kind: { const: "y" } } }, { type: "object" }] };
    expect(fields(doc, kinds).map((f) => [f.name, f.type])).toEqual([
      ["kind", '"x" or "y"'],
      ["n", "integer"],
    ]);
  });

  it("makes an example for every call without failing", () => {
    for (const c of all.flatMap((a) => a.calls)) {
      const text = curl(doc, c, "https://mdm.example");
      expect(text).toContain(`curl -X ${c.method} 'https://mdm.example/api/v1/`);
      for (const r of Object.values(c.responses)) fields(doc, jsonSchema(r.content));
    }
    const c = call("POST", "/api/v1/device-groups");
    expect(example(doc, jsonSchema(c.requestBody!.content))).toEqual({ name: "text" });
    expect(curl(doc, c, "")).toContain("Bearer $MYDM_TOKEN");
  });

  it("keeps quotes in the example inside the shell's quotes", () => {
    const odd = { ...call("POST", "/api/v1/device-groups"), requestBody: { content: { "application/json": { schema: { const: "it's" } } } } };
    expect(curl(doc, odd, "")).toContain(`-d '"it'\\''s"'`);
  });
});
