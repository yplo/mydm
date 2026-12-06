// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
import { t } from "./i18n";
// Browser side of security-key sign-in (WebAuthn): turns the server's JSON options into the
// browser's binary form and the results back into base64url for the server.

function fromB64(s: string): ArrayBuffer {
  const b = atob(s.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(s.length / 4) * 4, "="));
  const out = new Uint8Array(b.length);
  for (let i = 0; i < b.length; i++) out[i] = b.charCodeAt(i);
  return out.buffer;
}

function toB64(buf: ArrayBuffer): string {
  const b = new Uint8Array(buf);
  let s = "";
  for (const x of b) s += String.fromCharCode(x);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Json = any;

/** Register a key: returns what POST /me/factors/{id}/confirm expects. */
export async function createCredential(opts: Json): Promise<{ client_data_json: string; attestation_object: string }> {
  const cred = (await navigator.credentials.create({
    publicKey: {
      ...opts,
      challenge: fromB64(opts.challenge),
      user: { ...opts.user, id: fromB64(opts.user.id) },
      excludeCredentials: (opts.excludeCredentials ?? []).map((c: Json) => ({ ...c, id: fromB64(c.id) })),
    },
  })) as PublicKeyCredential | null;
  if (!cred) throw new Error(t("No key was registered."));
  const r = cred.response as AuthenticatorAttestationResponse;
  return { client_data_json: toB64(r.clientDataJSON), attestation_object: toB64(r.attestationObject) };
}

/** Sign in with a key: returns the `code` for POST /auth/login/verify (kind webauthn). */
export async function getAssertion(opts: Json): Promise<string> {
  const cred = (await navigator.credentials.get({
    publicKey: {
      ...opts,
      challenge: fromB64(opts.challenge),
      allowCredentials: (opts.allowCredentials ?? []).map((c: Json) => ({ ...c, id: fromB64(c.id) })),
    },
  })) as PublicKeyCredential | null;
  if (!cred) throw new Error(t("No key answered."));
  const r = cred.response as AuthenticatorAssertionResponse;
  return JSON.stringify({
    credential_id: toB64(cred.rawId),
    client_data_json: toB64(r.clientDataJSON),
    authenticator_data: toB64(r.authenticatorData),
    signature: toB64(r.signature),
  });
}
