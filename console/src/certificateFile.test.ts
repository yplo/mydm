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
import type { CertInfo } from "./caFiles";
import { foundIn, fromText, isRoot, withCertificate, withImported } from "./certificateFile";
import { initialValue, SchemaField } from "./schemaForm";

const block = (label: string, body: string) => `-----BEGIN ${label}-----\r\n${body}\r\n-----END ${label}-----\r\n`;
const cert = (body: string, is_ca: boolean, is_root: boolean): CertInfo => ({ certificate_pem: block("CERTIFICATE", body), sha256: body, subject: `CN=${body}`, is_ca, is_root });

test("PEM and base64 text become one line of base64", () => {
  expect(fromText(block("CERTIFICATE", "MIIB\r\nAAAA"))).toEqual({ x509: "MIIBAAAA" });
  expect(fromText(" MIIB\n AAAA ")).toEqual({ x509: "MIIBAAAA" });
  expect(fromText("")).toEqual({ x509: "" });
});

test("a private key is never taken", () => {
  expect(fromText(block("PRIVATE KEY", "S0VZ"))).toEqual({ problem: "none" });
  expect(fromText("-----BEGIN PRIVATE KEY-----\nS0VZ")).toEqual({ problem: "none" });
});

test("pasted text takes one certificate", () => {
  expect(fromText(block("PRIVATE KEY", "S0VZ") + block("CERTIFICATE", "MIIB"))).toEqual({ x509: "MIIB" });
  expect(fromText(block("CERTIFICATE", "MIIB") + block("CERTIFICATE", "MIIC"))).toEqual({ problem: "several" });
});

test("a file's certificates are sorted, and a device's own is left out", () => {
  const found = foundIn([cert("LEAF", false, false), cert("INTR", true, false), cert("ROOT", true, true), cert("ROOT", true, true), cert("HAVE", true, true)], ["HA\nVE"]);
  expect(found.map((f) => [f.x509, f.store, f.skip])).toEqual([
    ["LEAF", "intermediate", "not_ca"],
    ["INTR", "intermediate", undefined],
    ["ROOT", "root", undefined],
    ["HAVE", "root", "have"],
  ]);
});

test("importing into an entry sets its store with the certificate", () => {
  const [int, root] = foundIn([cert("INTR", true, false), cert("ROOT", true, true)], []);
  expect(withImported({ name: "", x509: "OLD", store: "root" }, "x509", int)).toEqual({ name: "", x509: "INTR", store: "intermediate" });
  expect(withImported({ name: "", x509: "" }, "x509", int)).toEqual({ name: "", x509: "INTR", store: "intermediate" });
  expect(withImported({ name: "", x509: "OLD", store: "intermediate" }, "x509", root)).toEqual({ name: "", x509: "ROOT", store: "root" });
});

test("the tick to trust a root anyway goes with the certificate it was for", () => {
  const ticked = { name: "", x509: "OLD", store: "root", trust_anyway: true };
  expect(isRoot(ticked)).toBe(false);
  expect(withCertificate(ticked, "x509", "NEW")).toEqual({ name: "", x509: "NEW", store: "root" });
  expect(withCertificate(ticked, "x509", undefined)).toEqual({ name: "", store: "root" });
  const [root] = foundIn([cert("ROOT", true, true)], []);
  expect(withImported(ticked, "x509", root)).toEqual({ name: "", x509: "ROOT", store: "root" });
  const phone = { GUID: "a", Type: "Authority", X509: "OLD", mdm: { trust_anyway: true } };
  expect(isRoot(phone)).toBe(false);
  expect(withCertificate(phone, "X509", "NEW")).toEqual({ GUID: "a", Type: "Authority", X509: "NEW" });
  expect(isRoot({ x509: "A" })).toBe(true);
  expect(isRoot({ x509: "A", store: "intermediate" })).toBe(false);
});

test("the forms ask for the certificate, never for its name", () => {
  const load = (f: string) => JSON.parse(readFileSync(join(__dirname, "..", "..", "schema", "settings", `${f}.schema.json`), "utf8")) as JsonSchema;
  const show = (schema: JsonSchema, value: unknown) => renderToString(createElement(SchemaField, { name: "x", schema, value: value as never, onChange: () => {} }));
  const desktop = load("desktop.ca_certificates@1");
  expect(show(desktop, { certificates: [] })).toContain("Import from file");
  const html = show(desktop, { certificates: [initialValue(desktop.properties!.certificates.items!)] });
  expect(html).toContain("Import from file");
  expect(html).toContain("Store");
  expect(html).not.toMatch(/>Name\b/);
  const android = load("android.ca_certificate@1");
  const phone = show(android, initialValue(android));
  expect(phone).toContain("Import from file");
  expect(phone).not.toContain("Certificate id");
});
