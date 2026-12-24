// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// A certificate field's text and files as settings hold them: base64 DER on one line. Only a
// certificate is ever taken out of a PEM file, so a private key beside it never leaves this tab.

export type Picked = { x509: string } | { problem: "several" | "none" };

/** What was typed or pasted: PEM text, or base64 as it is. */
export function fromText(text: string): Picked {
  if (!text.includes("-----")) return { x509: text.replace(/\s+/g, "") };
  const found = [...text.matchAll(/-----BEGIN (?:X509 |TRUSTED )?CERTIFICATE-----([\s\S]*?)-----END (?:X509 |TRUSTED )?CERTIFICATE-----/g)];
  if (found.length === 0) return { problem: "none" };
  if (found.length > 1) return { problem: "several" };
  return { x509: found[0][1].replace(/\s+/g, "") };
}

/** A chosen file: PEM, or the DER bytes of a CER or DER file. */
export function fromFile(bytes: Uint8Array): Picked {
  const text = new TextDecoder().decode(bytes);
  if (text.includes("-----BEGIN ")) return fromText(text);
  // A certificate is an ASN.1 SEQUENCE; anything else is some other file.
  if (bytes[0] !== 0x30) return { problem: "none" };
  let raw = "";
  for (const b of bytes) raw += String.fromCharCode(b);
  return { x509: btoa(raw) };
}
