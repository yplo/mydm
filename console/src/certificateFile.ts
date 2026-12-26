// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// A certificate field's text, and what an import takes from a file: base64 DER on one line. Only
// CA certificates are ever taken; a private key beside them never leaves this tab.
import type { CertInfo } from "./caFiles";

export type Picked = { x509: string } | { problem: "several" | "none" };

/** What was typed or pasted: PEM text, or base64 as it is. */
export function fromText(text: string): Picked {
  if (!text.includes("-----")) return { x509: text.replace(/\s+/g, "") };
  const found = [...text.matchAll(/-----BEGIN (?:X509 |TRUSTED )?CERTIFICATE-----([\s\S]*?)-----END (?:X509 |TRUSTED )?CERTIFICATE-----/g)];
  if (found.length === 0) return { problem: "none" };
  if (found.length > 1) return { problem: "several" };
  return { x509: found[0][1].replace(/\s+/g, "") };
}

/** A certificate of an imported file, and what becomes of it. */
export interface Found {
  x509: string;
  sha256: string;
  subject: string;
  store: "root" | "intermediate";
  /** Why it is left out: a server's or person's own certificate, or one the list has already. */
  skip?: "not_ca" | "have";
}

/** Whether an entry must be a real root: it goes to the root store without "Trust it anyway"
 * (in `mdm` on the setting for phones alone, `android.ca_certificate@1`). */
export function isRoot(entry: object): boolean {
  const e = entry as { store?: unknown; trust_anyway?: unknown; mdm?: { trust_anyway?: unknown } };
  return e.store !== "intermediate" && e.trust_anyway !== true && e.mdm?.trust_anyway !== true;
}

/** An entry with another certificate in it: "Trust it anyway" was said about the one before. */
export function withCertificate<T extends object>(entry: T, field: string, x509: string | undefined): T {
  const { [field]: _old, trust_anyway: _tick, mdm: _phone, ...rest } = entry as { [k: string]: unknown };
  return (x509 === undefined ? rest : { ...rest, [field]: x509 }) as T;
}

/** An entry of a certificate list with an imported certificate in it: its store goes with the
 * certificate, or an intermediate would stay in the root store, the default. */
export function withImported<T extends object>(entry: T, field: string, f: Pick<Found, "x509" | "store">): T & { store: Found["store"] } {
  return { ...withCertificate(entry, field, f.x509), store: f.store };
}

/** Sorts what a file holds: roots, intermediates (also cross-signed ones), and what is left out. */
export function foundIn(certs: CertInfo[], have: string[]): Found[] {
  const there = new Set(have.map((x) => x.replace(/\s+/g, "")));
  const seen = new Set<string>();
  const out: Found[] = [];
  for (const c of certs) {
    if (seen.has(c.sha256)) continue;
    seen.add(c.sha256);
    const p = fromText(c.certificate_pem);
    if (!("x509" in p)) continue;
    const skip = !c.is_ca ? "not_ca" : there.has(p.x509) ? "have" : undefined;
    out.push({ x509: p.x509, sha256: c.sha256, subject: c.subject, store: c.is_root ? "root" : "intermediate", ...(skip ? { skip } : {}) });
  }
  return out;
}
