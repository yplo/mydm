// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { describe, expect, it } from "vitest";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { initialValue, prune } from "./schemaForm";
import type { JsonSchema } from "./api";

const dir = join(__dirname, "..", "..", "schema", "settings");
const schemas: [string, JsonSchema][] = readdirSync(dir)
  .filter((f) => f.endsWith(".schema.json"))
  .map((f) => [f, JSON.parse(readFileSync(join(dir, f), "utf8")) as JsonSchema]);

describe("schema forms", () => {
  it("builds a starting value for every shipped setting schema", () => {
    expect(schemas.length).toBeGreaterThanOrEqual(11);
    for (const [name, s] of schemas) {
      const v = initialValue(s);
      expect(v, name).toBeTypeOf("object");
      for (const req of s.required ?? []) expect(v, `${name}.${req}`).toHaveProperty(req);
    }
  });

  it("fills consts and defaults", () => {
    const wifi = schemas.find(([n]) => n.startsWith("android.wifi@1"))![1];
    const v = initialValue(wifi) as Record<string, unknown>;
    expect(v.Type).toBe("WiFi");
  });

  it("prunes untouched optional fields but keeps required ones", () => {
    const s: JsonSchema = {
      type: "object",
      required: ["a"],
      properties: { a: { type: "string" }, b: { type: "string" }, c: { type: "object", properties: { d: { type: "string" } } } },
    };
    expect(prune({ a: "", b: "", c: { d: "" } }, s)).toEqual({ a: "" });
    expect(prune({ a: "x", b: "y" }, s)).toEqual({ a: "x", b: "y" });
    expect(prune({}, { type: "object", properties: {} })).toBeUndefined();
  });
});
