// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// CA files in and out (docs/design/root-ca-rotation.md, "Build spec: CA files as PEM, DER and
// PKCS#12"): certificates as PEM or DER bytes, which certificate of a file is meant, file names.
// Files are read by the ceremony module (mdm_ceremony::formats); for a certificate it leaves a
// private key out, so nothing here that goes to the server ever holds one.
import type { Ceremony, RootCaFile } from "./keySetupSteps";

/** Files the pickers offer: certificates, and P12 files. */
export const CERT_FILES = ".pem,.crt,.cer,.der,.p12,.pfx";
/** The module's message for a P12 file read without its password (mdm_ceremony::formats). */
export const PASSWORD_NEEDED = "password needed";

/** A certificate read from a file (mdm_ceremony::formats::CertInfo). */
export interface CertInfo {
  certificate_pem: string;
  sha256: string;
  subject: string;
  is_ca: boolean;
  is_root: boolean;
}

/** The bytes inside a PEM block: what a CER or DER file holds. */
export function pemToDer(pem: string): Uint8Array {
  const body = /-----BEGIN [^-]+-----([\s\S]*?)-----END/.exec(pem)?.[1];
  if (!body) throw new Error("not PEM");
  return Uint8Array.from(atob(body.replace(/\s+/g, "")), (ch) => ch.charCodeAt(0));
}

/** `mydm-root-3fa9c1d2` and the like: what it is, and the start of the certificate's SHA-256. */
export function caFileName(role: string, sha256?: string | null): string {
  return `mydm-${role.replace(/_/g, "-")}${sha256 ? `-${sha256.slice(0, 8).toLowerCase()}` : ""}`;
}

export function readCertificates(c: Ceremony, file: Uint8Array, password?: string): CertInfo[] {
  return JSON.parse(c.readCertificates(file, password));
}

/** What to register from a root's file: the root and, when the file has it, the certificate in the
 * same name that the root before it signed. */
export function rootOf(certs: CertInfo[]): { certificate_pem: string; cross_certificate_pem?: string } | null {
  const root = certs.find((x) => x.is_root);
  if (!root) return null;
  const cross = certs.find((x) => !x.is_root && x.is_ca && x.subject === root.subject);
  return { certificate_pem: root.certificate_pem, ...(cross ? { cross_certificate_pem: cross.certificate_pem } : {}) };
}

/** The signed intermediate in a file that may hold its whole chain: the first CA that isn't a root. */
export function intermediateOf(certs: CertInfo[]): string | null {
  return (certs.find((x) => x.is_ca && !x.is_root) ?? null)?.certificate_pem ?? null;
}

/** An existing root CA with its key, for key setup. */
export interface OwnRoot {
  root_ca: RootCaFile;
  family: "ecdsa" | "rsa";
}

export function readOwnRoot(c: Ceremony, file: Uint8Array, password?: string): OwnRoot {
  return JSON.parse(c.readRootCa(file, password));
}
