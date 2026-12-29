// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// The single sign-on form on the Access page: what `GET /api/v1/oidc` returns and what `PUT` takes.

export interface Mapping {
  group: string;
  role: string;
  device_group_ids?: string[];
}

export interface Provider {
  kind?: string;
  issuer: string;
  client_id: string;
  redirect_uri: string;
  groups_claim: string;
  role_mappings: Mapping[];
  subject_mode?: string;
  roles_claim?: string;
  graph_tenant_id?: string | null;
  graph_base_url?: string;
  client_auth?: string;
}

export interface SsoForm {
  issuer: string;
  client_id: string;
  client_secret: string;
  redirect_uri: string;
  groups_claim: string;
  maps: Mapping[];
  /** `sub`, `entra_oid`, or "" (only before the first save: the server picks one from the issuer). */
  subject_mode: string;
  roles_claim: string;
  graph_tenant_id: string;
  graph_base_url: string;
  /** How MyDM proves itself: `client_secret`, or `private_key_jwt` (its own certificate). */
  client_auth: string;
}

export const DEFAULT_GRAPH_URL = "https://graph.microsoft.com";

/** The form as it opens: the saved provider, or the defaults for a new one. */
export function ssoForm(p: Provider | null | undefined, origin: string): SsoForm {
  return {
    issuer: p?.issuer ?? "",
    client_id: p?.client_id ?? "",
    client_secret: "",
    redirect_uri: p?.redirect_uri ?? `${origin}/api/v1/auth/oidc/callback`,
    groups_claim: p?.groups_claim ?? "groups",
    maps: p?.role_mappings ?? [{ group: "", role: "read_only" }],
    subject_mode: p?.subject_mode ?? "",
    roles_claim: p?.roles_claim ?? "roles",
    graph_tenant_id: p?.graph_tenant_id ?? "",
    graph_base_url: p?.graph_base_url ?? DEFAULT_GRAPH_URL,
    client_auth: p?.client_auth ?? "client_secret",
  };
}

/** Microsoft Entra ID's sign-in host: the server picks `entra_oid` for its issuers when nothing is chosen. */
export function isEntraIssuer(issuer: string): boolean {
  try {
    return new URL(issuer.trim()).hostname.toLowerCase() === "login.microsoftonline.com";
  } catch {
    return false;
  }
}

/**
 * The body of `PUT /api/v1/oidc`. An empty subject mode is left out, so the server picks one from the
 * issuer; an empty Graph tenant is sent as "" (the server clears it); an empty client secret is left out
 * (the stored one is kept).
 */
export function ssoBody(f: SsoForm) {
  return {
    issuer: f.issuer.trim(),
    client_id: f.client_id.trim(),
    client_secret: f.client_secret || undefined,
    redirect_uri: f.redirect_uri.trim(),
    groups_claim: f.groups_claim.trim() || "groups",
    role_mappings: f.maps.filter((m) => m.group.trim()),
    subject_mode: f.subject_mode || undefined,
    roles_claim: f.roles_claim.trim() || "roles",
    graph_tenant_id: f.graph_tenant_id.trim(),
    graph_base_url: f.graph_base_url.trim() || DEFAULT_GRAPH_URL,
    client_auth: f.client_auth,
  };
}
