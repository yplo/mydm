// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// What a certificate field takes from text and files, and which fields its form shows.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { renderToString } from "react-dom/server";
import { createElement } from "react";
import { expect, test } from "vitest";
import type { JsonSchema } from "./api";
import { fromFile, fromText } from "./certificateFile";
import { initialValue, SchemaField } from "./schemaForm";

const block = (label: string, body: string) => `-----BEGIN ${label}-----\r\n${body}\r\n-----END ${label}-----\r\n`;
const bytes = (s: string) => new TextEncoder().encode(s);

test("PEM and base64 text become one line of base64", () => {
  expect(fromText(block("CERTIFICATE", "MIIB\r\nAAAA"))).toEqual({ x509: "MIIBAAAA" });
  expect(fromText(" MIIB\n AAAA ")).toEqual({ x509: "MIIBAAAA" });
  expect(fromText("")).toEqual({ x509: "" });
});

test("a private key is never taken", () => {
  expect(fromText(block("PRIVATE KEY", "S0VZ"))).toEqual({ problem: "none" });
  expect(fromText("-----BEGIN PRIVATE KEY-----\nS0VZ")).toEqual({ problem: "none" });
  expect(fromFile(bytes(block("PRIVATE KEY", "S0VZ") + block("CERTIFICATE", "MIIB")))).toEqual({ x509: "MIIB" });
});

test("files: DER bytes, one certificate each", () => {
  expect(fromFile(Uint8Array.from([0x30, 0x82, 0xff]))).toEqual({ x509: "MIL/" });
  expect(fromFile(bytes("hello"))).toEqual({ problem: "none" });
  expect(fromFile(bytes(block("CERTIFICATE", "MIIB") + block("CERTIFICATE", "MIIC")))).toEqual({ problem: "several" });
});

test("the forms ask for the certificate, never for its name", () => {
  const load = (f: string) => JSON.parse(readFileSync(join(__dirname, "..", "..", "schema", "settings", `${f}.schema.json`), "utf8")) as JsonSchema;
  const show = (schema: JsonSchema, value: unknown) => renderToString(createElement(SchemaField, { name: "x", schema, value: value as never, onChange: () => {} }));
  const desktop = load("desktop.ca_certificates@1");
  const html = show(desktop, { certificates: [initialValue(desktop.properties!.certificates.items!)] });
  expect(html).toContain("Choose a certificate file");
  expect(html).toContain("Store");
  expect(html).not.toMatch(/>Name\b/);
  const android = load("android.ca_certificate@1");
  const phone = show(android, initialValue(android));
  expect(phone).toContain("Choose a certificate file");
  expect(phone).not.toContain("Certificate id");
});
